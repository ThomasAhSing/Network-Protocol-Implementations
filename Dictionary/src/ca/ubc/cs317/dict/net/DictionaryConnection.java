package ca.ubc.cs317.dict.net;

import ca.ubc.cs317.dict.model.Database;
import ca.ubc.cs317.dict.model.Definition;
import ca.ubc.cs317.dict.model.MatchingStrategy;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.Socket;
import java.util.*;

/**
 * Created by Jonatan on 2017-09-09.
 */
public class DictionaryConnection {

    private static final int DEFAULT_PORT = 2628;
    private Socket dictSocket;        // 1st statement
    private PrintWriter out;
    private BufferedReader in;

    /** Establishes a new connection with a DICT server using an explicit host and port number, and handles initial
     * welcome messages.
     *
     * @param host Name of the host where the DICT server is running
     * @param port Port number used by the DICT server
     * @throws DictConnectionException If the host does not exist, the connection can't be established, or the messages
     * don't match their expected value.
     */
    public DictionaryConnection(String host, int port) throws DictConnectionException {

        try {
            // create socket and input / output streams
            this.dictSocket = new Socket(host, port);
            this.out = new PrintWriter(dictSocket.getOutputStream(), true);
            this.in = new BufferedReader(new InputStreamReader(dictSocket.getInputStream()));
            Status welcomeStatus = Status.readStatus(in);
            if (welcomeStatus.getStatusCode() != 220) {
                throw new DictConnectionException("Invalid welcome message from server: " + welcomeStatus.getDetails());
            }
        } catch (Exception e) {
            throw new DictConnectionException("Failed to connect to DICT server", e);
        }
        
    }

    /** Establishes a new connection with a DICT server using an explicit host, with the default DICT port number, and
     * handles initial welcome messages.
     *
     * @param host Name of the host where the DICT server is running
     * @throws DictConnectionException If the host does not exist, the connection can't be established, or the messages
     * don't match their expected value.
     */
    public DictionaryConnection(String host) throws DictConnectionException {
        this(host, DEFAULT_PORT);
    }

    /** Sends the final QUIT message and closes the connection with the server. This function ignores any exception that
     * may happen while sending the message, receiving its reply, or closing the connection.
     *
     */
    public synchronized void close() {
        if (out != null) {
            out.println("QUIT");
        }
        
        try {
            if (dictSocket != null) {
                dictSocket.close();
            }
        } catch (Exception e) {
            // ignore any exceptions
        }
    }

    /** Requests and retrieves all definitions for a specific word.
     *
     * @param word The word whose definition is to be retrieved.
     * @param database The database to be used to retrieve the definition. A special database may be specified,
     *                 indicating either that all regular databases should be used (database name '*'), or that only
     *                 definitions in the first database that has a definition for the word should be used
     *                 (database '!').
     * @return A collection of Definition objects containing all definitions returned by the server.
     * @throws DictConnectionException If the connection was interrupted or the messages don't match their expected value.
     */
    public synchronized Collection<Definition> getDefinitions(String word, Database database) throws DictConnectionException {
        Collection<Definition> set = new ArrayList<>();
        out.println("DEFINE " + database.getName() + " \"" + word + "\"");

        Status status = Status.readStatus(in);

        if (status.getStatusCode() != 150) { // return empty list if a DB error is received
            return set;
        }

        while (true) {
            Status lineStatus = Status.readStatus(in);

            if (lineStatus.getStatusCode() == 250) { // reached end of definitions
                break;
            }

            if (lineStatus.getStatusCode() == 151) { // new definition in list
                String details = lineStatus.getDetails();
                String[] atoms = DictStringParser.splitAtoms(details); //parse details to atoms to get word and database
                
                Definition newDef = new Definition(atoms[0], atoms[1]);

                StringBuilder sb = new StringBuilder(); // to fetch and structure defintion body
                try {
                    String bodyLine;
                    while ((bodyLine = in.readLine()) != null) {
                        if (bodyLine.equals(".")) {
                            break;
                        }
                        sb.append(bodyLine);
                        sb.append("\n");
                    }
                } catch (IOException e) {
                    throw new DictConnectionException("Error reading definition body", e);
                }

                newDef.setDefinition(sb.toString());
                set.add(newDef);
            }
        }

        return set;
    }

    /** Requests and retrieves a list of matches for a specific word pattern.
     *
     * @param word     The word whose definition is to be retrieved.
     * @param strategy The strategy to be used to retrieve the list of matches (e.g., prefix, exact).
     * @param database The database to be used to retrieve the definition. A special database may be specified,
     *                 indicating either that all regular databases should be used (database name '*'), or that only
     *                 matches in the first database that has a match for the word should be used (database '!').
     * @return A set of word matches returned by the server.
     * @throws DictConnectionException If the connection was interrupted or the messages don't match their expected value.
     */
    public synchronized Set<String> getMatchList(String word, MatchingStrategy strategy, Database database) throws DictConnectionException {
        Set<String> set = new LinkedHashSet<>();
        out.println("MATCH " + database.getName() + " " + strategy.getName() + " \"" + word + "\"");

        Status status = Status.readStatus(in);

        if (status.getStatusCode() != 152) { // return empty list if a DB or strategy error is received
            return set;
        }
        try {
            String line = in.readLine();
            while (line != null) {
                if (line.equals(".")) { // read lines until . terminator indicator
                    break;
                }   
                String[] atoms = DictStringParser.splitAtoms(line); // parse line to atoms to get word matches
                if (atoms.length >=2) {
                    set.add(atoms[1]);
                }
                line = in.readLine();
            }
            Status endStatus = Status.readStatus(in);
            if (endStatus.getStatusCode() != 250) {
                throw new DictConnectionException("Unexpected status after fetching matches: " + endStatus.getStatusCode());
            }
        } catch (IOException e) {
            throw new DictConnectionException("Error getting list of matches", e);
        }

        return set;
    }

    /** Requests and retrieves a map of database name to an equivalent database object for all valid databases used in the server.
     *
     * @return A map of Database objects supported by the server.
     * @throws DictConnectionException If the connection was interrupted or the messages don't match their expected value.
     */
    public synchronized Map<String, Database> getDatabaseList() throws DictConnectionException {
        Map<String, Database> databaseMap = new HashMap<>();
        out.println("SHOW DATABASES");

        Status status = Status.readStatus(in);

        if (status.getStatusCode() != 110) { // return empty map if error is received
            return databaseMap; 
        }
        try {
            String line = in.readLine();
            while (line != null) {
                if (line.equals(".")) { // read lines until . terminator indicator
                    break;
                }   
                String[] atoms = DictStringParser.splitAtoms(line); // parse line to atoms to get database name and description
                if (atoms.length >=2) {
                    Database db = new Database(atoms[0], atoms[1]);
                    databaseMap.put(db.getName(), db);
                }
                line = in.readLine();
            }
            Status endStatus = Status.readStatus(in);
            if (endStatus.getStatusCode() != 250) {
                throw new DictConnectionException("Unexpected status after fetching databases: " + endStatus.getStatusCode());
            }
        } catch (IOException e) {
            throw new DictConnectionException("Error getting list of databases", e);
        }

        return databaseMap;
    }

    /** Requests and retrieves a list of all valid matching strategies supported by the server.
     *
     * @return A set of MatchingStrategy objects supported by the server.
     * @throws DictConnectionException If the connection was interrupted or the messages don't match their expected value.
     */
    public synchronized Set<MatchingStrategy> getStrategyList() throws DictConnectionException {
        Set<MatchingStrategy> set = new LinkedHashSet<>();
        out.println("SHOW STRATEGIES");
        Status status = Status.readStatus(in);

        if (status.getStatusCode() != 111) { // return empty set if error is received
            return set;
        }
        try {
            String line = in.readLine();
            while (line != null) {
                if (line.equals(".")) { // read lines until . terminator indicator
                    break;
                }   
                String[] atoms = DictStringParser.splitAtoms(line); // parse line to atoms to get strategy name and description
                if (atoms.length >=2) {
                    MatchingStrategy ms = new MatchingStrategy(atoms[0], atoms[1]);
                    set.add(ms);
                }
                line = in.readLine();
            }
            Status endStatus = Status.readStatus(in);
            if (endStatus.getStatusCode() != 250) {
                throw new DictConnectionException("Unexpected status after fetching strategies: " + endStatus.getStatusCode());
            }
        } catch (IOException e) {
            throw new DictConnectionException("Error reading strategy list", e);
        }
 
        return set;
    }

    /** Requests and retrieves detailed information about the currently selected database.
     *
     * @return A string containing the information returned by the server in response to a "SHOW INFO <db>" command.
     * @throws DictConnectionException If the connection was interrupted or the messages don't match their expected value.
     */
    public synchronized String getDatabaseInfo(Database d) throws DictConnectionException {
	    StringBuilder sb = new StringBuilder();
        out.println("SHOW INFO " + d.getName());
        Status status = Status.readStatus(in);

        if (status.getStatusCode() == 550) {
            throw new DictConnectionException("Database " +  d.getName() + " not found");
        }
        if (status.getStatusCode() != 112) {
            throw new DictConnectionException("Unexpected status when fetching database info: " + status.getStatusCode());
        }
        try {
            String line = in.readLine();
            while (line != null) {
                if (line.equals(".")) { // read lines until . terminator indicator
                    break;
                }   
                sb.append(line);
                sb.append("\n");
                line = in.readLine();
            }
            Status endStatus = Status.readStatus(in);
            if (endStatus.getStatusCode() != 250) {
                throw new DictConnectionException("Unexpected status after fetching database info: " + endStatus.getStatusCode());
            }
        } catch (IOException e) {
            throw new DictConnectionException("Error reading database info", e);
        }
        return sb.toString();
    }
}
