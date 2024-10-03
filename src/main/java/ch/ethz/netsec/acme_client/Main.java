package ch.ethz.netsec.acme_client;

import ch.ethz.netsec.acme_client.DNSServer;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.util.concurrent.TimeUnit;

import ch.ethz.netsec.acme_client.HTTP01Handler;
import ch.ethz.netsec.acme_client.DNS01Handler;

class Main {
    public static void main(String[] args) {
        try {
            // Hint: You may want to start by parsing command line arguments and
            // perform some sanity checks first. The `org.apache.commons.cli`
            // pacakge will suffice.

            HttpServer http01_server = HttpServer.create(new InetSocketAddress("0.0.0.0", 5002), 0);
            http01_server.createContext("/", new HTTP01Handler());
            DNSServer dns01_server = new DNSServer(new InetSocketAddress("0.0.0.0", 10053), new DNS01Handler());
            // Hint: You will need more HTTP servers

            http01_server.start();
            dns01_server.start();

            // Your code should go here

            http01_server.stop(0);
            dns01_server.stop();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
