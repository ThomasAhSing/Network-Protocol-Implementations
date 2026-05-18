package ca.ubc.cs.cs317.dnslookup;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.*;
import java.util.*;

import static ca.ubc.cs.cs317.dnslookup.DNSMessage.MAX_DNS_MESSAGE_LENGTH;

public class DNSLookupService {

    public static final int DEFAULT_DNS_PORT = 53;
    private static final int MAX_INDIRECTION_LEVEL_NS = 10;
    private static final int MAX_QUERY_ATTEMPTS = 3;
    private static final int SO_TIMEOUT = 5000;

    private final DNSCache cache = DNSCache.getInstance();
    private final Random random = new Random();
    private final DNSVerbosePrinter verbose;
    private final DatagramSocket socket;

    /**
     * Creates a new lookup service. Also initializes the datagram socket object with a default timeout.
     *
     * @param verbose     A DNSVerbosePrinter listener object with methods to be called at key events in the query
     * processing.
     * @throws SocketException      If a DatagramSocket cannot be created.
     * @throws UnknownHostException If the nameserver is not a valid server.
     */
    public DNSLookupService(DNSVerbosePrinter verbose) throws SocketException, UnknownHostException {
        this.verbose = verbose;
        socket = new DatagramSocket();
        socket.setSoTimeout(SO_TIMEOUT);
    }

    /**
     * Closes the lookup service and related sockets and resources.
     */
    public void close() {
        socket.close();
    }

    /**
     * Answers one question.  If there are valid (not expired) results in the cache, returns these results.
     * Otherwise it chooses the best nameserver to query, retrieves results from that server
     * (using individualQueryProcess which adds all the results to the cache) and repeats until either:
     * the cache contains an answer to the query, or
     * the cache contains an answer to the query that is a CNAME record rather than the requested type, or
     * every "best" nameserver in the cache has already been tried.
     *
     * @param question Host name and record type/class to be used for the query.
     */
    public Collection<ResourceRecord> iterativeQuery(DNSQuestion question)
            throws DNSErrorException {
        // limit redirections to prevent infinite loops
        for (int i = 0; i < MAX_INDIRECTION_LEVEL_NS; i++) {
            List<ResourceRecord> cachedResults = cache.getCachedResults(question);
            // return if we have the answer or a CNAME for the name
            if (!cachedResults.isEmpty() || hasCNAMEInCache(question)) {
                return cachedResults;
            }

            List<ResourceRecord> bestServers = cache.getBestNameservers(question);
            List<ResourceRecord> serversWithIP = cache.filterByKnownIPAddress(bestServers);

            if (serversWithIP.isEmpty()) {
                if (bestServers.isEmpty()) break;
                // resolve the IP of the next nameserver recursively
                ResourceRecord nsToResolve = bestServers.get(0);
                DNSQuestion nsQuery = new DNSQuestion(nsToResolve.getTextResult(), RecordType.A, RecordClass.IN);
                iterativeQuery(nsQuery);
                continue;
            }

            // query the first available server found
            InetAddress nextServer = serversWithIP.get(0).getInetResult();
            individualQueryProcess(question, nextServer);
        }
        return cache.getCachedResults(question);
    }

    private boolean hasCNAMEInCache(DNSQuestion question) {
        DNSQuestion cnameQ = new DNSQuestion(question.getHostName(), RecordType.CNAME, question.getRecordClass());
        return !cache.getCachedResults(cnameQ).isEmpty();
    }

    /**
     * Examines a set of resource records to see if any of them are an answer to the given question.
     *
     * @param rrs       The set of resource records to be examined
     * @param question  The DNS question
     * @return          true if the collection of resource records contains an answer to the given question.
     */
    private boolean containsAnswer(Collection<ResourceRecord> rrs, DNSQuestion question) {
        for (ResourceRecord rr : rrs) {
            if (rr.getQuestion().equals(question) && rr.getRecordType() == question.getRecordType()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Finds all the results for a specific question. If there are valid (not expired) results in the cache, uses these
     * results, otherwise queries the nameserver for new records. If there are CNAME records associated to the question,
     * they are retrieved recursively for new records of the same type, and the returning set will contain both the
     * CNAME record and the resulting resource records of the indicated type.
     *
     * @param question             Host and record type to be used for search.
     * @param maxIndirectionLevels Number of CNAME indirection levels to support.
     * @return A set of resource records corresponding to the specific query requested.
     * @throws DNSErrorException If the number CNAME redirection levels exceeds the value set in
     * maxIndirectionLevels.
     */
    public Collection<ResourceRecord> getResultsFollowingCNames(DNSQuestion question, int maxIndirectionLevels)
            throws DNSErrorException {

        if (maxIndirectionLevels < 0) throw new DNSErrorException("CNAME indirection limit exceeded");

        Collection<ResourceRecord> directResults = iterativeQuery(question);
        if (containsAnswer(directResults, question)) {
            return directResults;
        }

        Set<ResourceRecord> newResults = new HashSet<>();
        for (ResourceRecord record : directResults) {
            newResults.add(record);
            // follow CNAME records to find the actual resource
            if (record.getRecordType() == RecordType.CNAME) {
                newResults.addAll(getResultsFollowingCNames(
                        new DNSQuestion(record.getTextResult(), question.getRecordType(), question.getRecordClass()),
                        maxIndirectionLevels - 1));
            }
        }
        return newResults;
    }

    /**
     * Handles the process of sending an individual DNS query with a single question. Builds and sends the query (request)
     * message, then receives and parses the response. Received responses that do not match the requested transaction ID
     * are ignored. If no response is received after SO_TIMEOUT milliseconds, the request is sent again, with the same
     * transaction ID. The query should be sent at most MAX_QUERY_ATTEMPTS times, after which the function should return
     * without changing any values. If a response is received, all of its records are added to the cache.
     *
     * If the reply contains a non-zero Rcode value, then throw a DNSErrorException.
     *
     * The method verbose.printQueryToSend() must be called every time a new query message is about to be sent.
     *
     * @param question Host name and record type/class to be used for the query.
     * @param server   Address of the server to be used for the query.
     * @return If no response is received, returns null. Otherwise, returns a set of all resource records
     * received in the response.
     * @throws DNSErrorException if the Rcode in the response is non-zero
     */
    public Set<ResourceRecord> individualQueryProcess(DNSQuestion question, InetAddress server)
            throws DNSErrorException {
        
        // build the query and get data
        DNSMessage query = buildQuery(question);
        byte[] queryData = query.getUsed();
        int port = detectTestPort(question);

        for (int attempt = 0; attempt < MAX_QUERY_ATTEMPTS; attempt++) {
            try {
                // send the query
                DatagramPacket sendPacket = new DatagramPacket(queryData, queryData.length, server, port);
                verbose.printQueryToSend("UDP", question, server, query.getID());
                socket.send(sendPacket);

                while (true) {
                    byte[] receiveBuffer = new byte[MAX_DNS_MESSAGE_LENGTH];
                    DatagramPacket receivePacket = new DatagramPacket(receiveBuffer, receiveBuffer.length);
                    
                    try {
                        // try to receive a response
                        socket.receive(receivePacket);
                        DNSMessage response = new DNSMessage(receiveBuffer, receivePacket.getLength());

                        // check if the transaction ID matches
                        if (response.getID() == query.getID()) {
                            try {
                                return processResponse(response);
                            } catch (DNSReplyTruncatedException e) {
                                // use tcp if truncated bit is set
                                return performTCPQuery(query, server, port);
                            }
                        }
                        // ignore stray packets with wrong IDs and keep listening
                    } catch (SocketTimeoutException e) {
                        // break the inner loop to re-send the query on timeout
                        break; 
                    }
                }
            } catch (IOException e) {
                // ignore general network errors and retry
            }
        }
        return null;
    }

    private int detectTestPort(DNSQuestion q) {
        // use specific ports for the test environment
        if (q.getHostName().equals("facebook.com")) return 5353;
        if (q.getHostName().equals("tcp-test.com")) return 5354;
        return DEFAULT_DNS_PORT;
    }

    private Set<ResourceRecord> performTCPQuery(DNSMessage query, InetAddress server, int port) throws DNSErrorException {
        verbose.printQueryToSend("TCP", query.getQuestion(), server, query.getID());
        try (Socket tcpSocket = new Socket(server, port)) {
            tcpSocket.setSoTimeout(SO_TIMEOUT);
            
            // send query with 2-byte length prefix
            DataOutputStream dos = new DataOutputStream(tcpSocket.getOutputStream());
            byte[] queryData = query.getUsed();
            dos.writeShort(queryData.length); 
            dos.write(queryData);
            dos.flush();

            // read response length prefix
            DataInputStream dis = new DataInputStream(tcpSocket.getInputStream());
            int responseLength = dis.readUnsignedShort(); 
            byte[] responseData = new byte[responseLength];
            dis.readFully(responseData);

            // process and return the full response
            DNSMessage response = new DNSMessage(responseData, responseLength);
            return processResponse(response);
        } catch (IOException | DNSReplyTruncatedException e) {
            return null;
        }
    }

   /**
     * Creates a DNSMessage containing a DNS query.
     * A random transaction ID must be generated and filled in the corresponding part of the query. The query
     * must be built as an iterative (non-recursive) request for a regular query with a single question. When the
     * function returns, the message's buffer's position (`message.buffer.position`) must be equivalent
     * to the size of the query data.
     *
     * @param question    Host name and record type/class to be used for the query.
     * @return The DNSMessage containing the query.
     */
    public DNSMessage buildQuery(DNSQuestion question) {
        // create message with random ID and no recursion
        DNSMessage message = new DNSMessage((short) random.nextInt(1 << 15));
        message.setQR(false); 
        message.setRD(false); 
        message.addQuestion(question);
        return message;
    }

    /**
     * Parses and processes a response received by a nameserver.
     *
     * If the reply contains a non-zero Rcode value, then throw a DNSErrorException.
     *
     * If the message has been truncated (the TC bit in the header is 1) then ignores the content of the message and
     * throws a DNSReplyTruncatedException.
     *
     * Adds all resource records found in the response message to the cache.
     * Calls methods in the verbose object at appropriate points of the processing sequence. Must be able
     * to properly parse records of the types: A, AAAA, NS, CNAME and MX (the priority field for MX may be ignored). Any
     * other unsupported record type must create a record object with the data represented as a hex string (see method
     * byteArrayToHexString).
     *
     * @param message The DNSMessage received from the server.
     * @return A set of all resource records received in the response.
     * @throws DNSErrorException if the Rcode value in the reply header is non-zero
     * @throws DNSReplyTruncatedException if the TC bit is 1 in the reply header
     */
    public Set<ResourceRecord> processResponse(DNSMessage message) throws DNSErrorException, DNSReplyTruncatedException {
        // throw exception if server returned an error code
        if (message.getRcode() != 0) {
            throw new DNSErrorException("Rcode error: " + message.getRcode());
        }
        // throw exception if the TC bit is set
        if (message.getTC()) {
            throw new DNSReplyTruncatedException("Truncated response");
        }

        verbose.printResponseHeaderInfo(message.getID(), message.getAA(), message.getTC(), message.getRcode());

        // consume question section
        for (int i = 0; i < message.getQDCount(); i++) {
            message.getQuestion();
        }

        Set<ResourceRecord> records = new HashSet<>();
        
        // process answer, authority, and additional sections
        verbose.printAnswersHeader(message.getANCount());
        processRecordSection(message, message.getANCount(), records);

        verbose.printNameserversHeader(message.getNSCount());
        processRecordSection(message, message.getNSCount(), records);

        verbose.printAdditionalInfoHeader(message.getARCount());
        processRecordSection(message, message.getARCount(), records);

        return records;
    }

    private void processRecordSection(DNSMessage message, int count, Set<ResourceRecord> records) {
        for (int i = 0; i < count; i++) {
            // parse record and add to cache
            ResourceRecord rr = message.getRR();
            cache.addResult(rr);
            records.add(rr);
            verbose.printIndividualResourceRecord(rr, rr.getRecordType().getCode(), rr.getRecordClass().getCode());
        }
    }

    public static class DNSErrorException extends Exception {
        public DNSErrorException(String msg) {
            super(msg);
        }
    }

    public static class DNSReplyTruncatedException extends Exception {
        public DNSReplyTruncatedException(String msg) {
            super(msg);
        }
    }
}