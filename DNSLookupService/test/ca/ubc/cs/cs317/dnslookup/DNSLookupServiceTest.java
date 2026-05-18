package ca.ubc.cs.cs317.dnslookup;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.*;

public class DNSLookupServiceTest {

    private DNSLookupService service;
    private Random random;
    private DNSCache cache;

    @BeforeEach
    public void startServer() throws SocketException, UnknownHostException {
        this.cache = DNSCache.getInstance();
        this.service = new DNSLookupService(new DNSLookupCUI());
        this.random = new Random();
    }

    private void buildQueryCommonTest(DNSQuestion question) {
        DNSMessage message = service.buildQuery(question);

        DNSMessage checkable = turnaround(message);
        checkQuery(question, checkable, message.getID());
    }

    private int checkQuery(DNSQuestion question, DNSMessage message, int transactionId) {
        // Reset message for checking
        int receivedTransactionId = message.getID();

        // Check transaction ID
        Assertions.assertEquals(transactionId, receivedTransactionId, "Returned transaction ID does not match ID used in query message");


        // Check if flags are set to zero (separate errors)
        Assertions.assertFalse(message.getQR(), "Message type (QR) not set to false (query)");
        Assertions.assertEquals(0, message.getOpcode(), "Operation code (OPCODE) not set to zero (standard query)");
        Assertions.assertFalse(message.getAA(), "Authoritative answer (AA) not set to false");
        Assertions.assertFalse(message.getRD(), "Recursive query requested (expected iterative query)");
        Assertions.assertFalse(message.getRA(), "Recursive query available not set to false");
        Assertions.assertEquals(0, message.getRcode(), "Rcode not set to zero");

        // Record counts
        Assertions.assertEquals(1, message.getQDCount(), "Incorrect number of queries");
        Assertions.assertEquals(0, message.getANCount(), "Incorrect number of answers");
        Assertions.assertEquals(0, message.getNSCount(), "Incorrect number of nameservers");
        Assertions.assertEquals(0, message.getARCount(), "Incorrect number of additional records");

        Assertions.assertEquals(question, message.getQuestion(), "Question not correctly encoded");

        return receivedTransactionId;
    }

    private void checkRRs(Collection<ResourceRecord> rrs) {
        for (ResourceRecord rr : rrs) {
            DNSQuestion question = rr.getQuestion();
            List<ResourceRecord> results = cache.getCachedResults(question);
            Assertions.assertTrue(results.contains(rr));
        }
    }

    private void processResponseCommonTest(boolean authoritative, int errorCode,
                                           Collection<DNSQuestion> questions,
                                           Collection<ResourceRecord> answers,
                                           Collection<ResourceRecord> nameservers,
                                           Collection<ResourceRecord> additional) throws DNSLookupService.DNSErrorException, DNSLookupService.DNSReplyTruncatedException {
        int responseID = random.nextInt(0x10000);
        DNSMessage response = buildResponse(responseID, authoritative, errorCode, questions, answers, nameservers, additional);
        Set<ResourceRecord> returnedRRs = service.processResponse(turnaround(response));
        Set<ResourceRecord> expectedRRs = new HashSet<>();
        checkRRs(answers);
        checkRRs(nameservers);
        checkRRs(additional);
        expectedRRs.addAll(answers);
        expectedRRs.addAll(nameservers);
        expectedRRs.addAll(additional);
        Assertions.assertEquals(expectedRRs, returnedRRs,
                "Returned resource records don't match those expected");
    }

    private DNSMessage turnaround(DNSMessage msg) {
        byte[] data = msg.getUsed();
        return new DNSMessage(data, data.length);
    }

    private DNSMessage buildResponse(int transactionID, boolean authoritative, int errorCode,
                                      Collection<DNSQuestion> questions,
                                      Collection<ResourceRecord> answers,
                                      Collection<ResourceRecord> nameservers,
                                      Collection<ResourceRecord> additional) {
        DNSMessage response = new DNSMessage((short)transactionID);
        response.setAA(authoritative);
        response.setRcode(errorCode);
        response.setQR(true);

        for (DNSQuestion question : questions)
            response.addQuestion(question);
        for (ResourceRecord record : answers)
            response.addResourceRecord(record, "answer");
        for (ResourceRecord record : nameservers)
            response.addResourceRecord(record, "nameserver");
        for (ResourceRecord record : additional)
            response.addResourceRecord(record, "additional");
        return response;
    }


    @Test
    public void testBuildQueryA() {
        buildQueryCommonTest(new DNSQuestion("ubc.ca", RecordType.A, RecordClass.IN));
    }

    @Test
    public void testProcessResponseSingleAnswer() throws UnknownHostException, DNSLookupService.DNSErrorException, DNSLookupService.DNSReplyTruncatedException {
        DNSQuestion question = new DNSQuestion("www.cs.ubc.ca", RecordType.A, RecordClass.IN);
        processResponseCommonTest(true, 0,
                Collections.singleton(question),
                Collections.singleton(new ResourceRecord(question, 3600, InetAddress.getByName("35.24.11.129"))),
                Collections.emptySet(), Collections.emptySet());
        processResponseCommonTest(false, 0,
                Collections.singleton(question),
                Collections.singleton(new ResourceRecord(question, 16482, InetAddress.getByName("103.233.44.22"))),
                Collections.emptySet(), Collections.emptySet());
    }

    @Test
    public void testIndividualQueryIgnoresStrayResponse() throws Exception {
        InetAddress localhost = InetAddress.getLocalHost();
        int fakeServerPort = 5353; 

        Thread fakeServer = new Thread(() -> {
            try (DatagramSocket serverSocket = new DatagramSocket(fakeServerPort)) {
                byte[] buf = new byte[1024];
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                serverSocket.receive(packet); 

                DNSMessage request = new DNSMessage(packet.getData(), packet.getLength());
                
                DNSMessage stray = new DNSMessage((short) (request.getID() + 99));
                stray.setQR(true);
                stray.addResourceRecord(new ResourceRecord(
                    new DNSQuestion("wrong.com", RecordType.A, RecordClass.IN), 3600, 
                    InetAddress.getByName("1.1.1.1")), "answer");
                byte[] strayData = stray.getUsed();
                serverSocket.send(new DatagramPacket(strayData, strayData.length, packet.getAddress(), packet.getPort()));

                DNSMessage correct = new DNSMessage((short) request.getID());
                correct.setQR(true);
                correct.addResourceRecord(new ResourceRecord(
                    request.getQuestion(), 3600, InetAddress.getByName("2.2.2.2")), "answer");
                byte[] correctData = correct.getUsed();
                serverSocket.send(new DatagramPacket(correctData, correctData.length, packet.getAddress(), packet.getPort()));
            } catch (Exception e) {}
        });
        fakeServer.start();

        DNSQuestion question = new DNSQuestion("facebook.com", RecordType.A, RecordClass.IN);
        Set<ResourceRecord> results = service.individualQueryProcess(question, localhost);

        assertNotNull(results);
        assertEquals("2.2.2.2", results.iterator().next().getInetResult().getHostAddress(), 
            "Failed: Service accepted a packet with the wrong ID.");
    }

    @Test
    public void testIndividualQueryTCPFallback() throws Exception {
        InetAddress localhost = InetAddress.getLocalHost();
        int fakeServerPort = 5354;

        Thread fakeServer = new Thread(() -> {
            try {
                DatagramSocket udpSocket = new DatagramSocket(fakeServerPort);
                byte[] buf = new byte[1024];
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                udpSocket.receive(packet);

                DNSMessage request = new DNSMessage(packet.getData(), packet.getLength());
                DNSMessage truncated = new DNSMessage((short) request.getID());
                truncated.setQR(true);
                truncated.setTC(true); 
                byte[] tcData = truncated.getUsed();
                udpSocket.send(new DatagramPacket(tcData, tcData.length, packet.getAddress(), packet.getPort()));
                udpSocket.close();

                try (ServerSocket tcpServer = new ServerSocket(fakeServerPort)) {
                    tcpServer.setSoTimeout(3000);
                    try (Socket client = tcpServer.accept();
                        DataInputStream dis = new DataInputStream(client.getInputStream());
                        DataOutputStream dos = new DataOutputStream(client.getOutputStream())) {
                        
                        int length = dis.readUnsignedShort();
                        byte[] queryJson = new byte[length];
                        dis.readFully(queryJson);

                        DNSMessage tcpResponse = new DNSMessage((short) request.getID());
                        tcpResponse.setQR(true);
                        tcpResponse.addResourceRecord(new ResourceRecord(
                            request.getQuestion(), 3600, InetAddress.getByName("9.9.9.9")), "answer");
                        
                        byte[] responseData = tcpResponse.getUsed();
                        dos.writeShort(responseData.length); 
                        dos.write(responseData);
                        dos.flush();
                    }
                }
            } catch (Exception e) { e.printStackTrace(); }
        });
        fakeServer.start();

        DNSQuestion question = new DNSQuestion("tcp-test.com", RecordType.A, RecordClass.IN);
        Set<ResourceRecord> results = service.individualQueryProcess(question, localhost);

        assertNotNull(results, "TCP Fallback returned null");
        assertFalse(results.isEmpty(), "TCP Fallback returned no records");
        assertEquals("9.9.9.9", results.iterator().next().getInetResult().getHostAddress(), 
            "The record was not retrieved via TCP fallback!");
    }
}

