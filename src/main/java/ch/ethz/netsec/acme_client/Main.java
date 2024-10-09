package ch.ethz.netsec.acme_client;

import ch.ethz.netsec.acme_client.DNSServer;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.concurrent.TimeUnit;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import ch.ethz.netsec.acme_client.HTTP01Handler;
import ch.ethz.netsec.acme_client.jws.RS256;
import ch.ethz.netsec.acme_client.DNS01Handler;

class Main {
    public static void main(String[] args) {
        try {
            // Hint: You may want to start by parsing command line arguments and
            // perform some sanity checks first. The `org.apache.commons.cli`
            // pacakge will suffice.

            // Register Bouncy Castle as a provider.
            Security.addProvider(new BouncyCastleProvider());

            /* CL arguments, sanity checks */

            CLArgumentsParser clArgumentsParser = new CLArgumentsParser(args);
            if (!clArgumentsParser.tryParse())
                System.exit(1);

            // Challenge type
            if (clArgumentsParser.isDNSChallenge())
                System.out.println("Running a DNS challenge.");
            else if (clArgumentsParser.isHTTPChallenge())
                System.out.println("Running an HTTP01 challenge.");
            else
                throw new IllegalArgumentException("Challenge type: expected 'dns01' or 'http01'");

            // Directory
            System.out.println("Directory: " + clArgumentsParser.getDirectory());

            // IPv4 address
            System.out.println("IPv4 address: " + clArgumentsParser.getIPv4Address());

            // Domains
            System.out.println("Domains:");
            for (String domain : clArgumentsParser.getDomains())
                System.out.println("- " + domain);

            // Revoke
            System.out.println("Revoke: " + (clArgumentsParser.hasRevoke() ? "yes" : "no"));

            /* Servers */

            HttpServer http01_server = HttpServer.create(new InetSocketAddress("0.0.0.0", 5002), 0); // challenge server
            http01_server.createContext("/", new HTTP01Handler());
            DNSServer dns01_server = new DNSServer(new InetSocketAddress("0.0.0.0", 10053), new DNS01Handler());
            // Hint: You will need more HTTP servers

            http01_server.start();
            dns01_server.start();

            // Your code should go here
            final byte[] payload = { 123, 34, 105, 115, 115, 34, 58, 34, 106, 111, 101, 34, 44, 13, 10,
                    32, 34, 101, 120, 112, 34, 58, 49, 51, 48, 48, 56, 49, 57, 51, 56,
                    48, 44, 13, 10, 32, 34, 104, 116, 116, 112, 58, 47, 47, 101, 120, 97,
                    109, 112, 108, 101, 46, 99, 111, 109, 47, 105, 115, 95, 114, 111,
                    111, 116, 34, 58, 116, 114, 117, 101, 125 };
            System.out.println(RS256.produce(new String(payload, StandardCharsets.UTF_8)));

            http01_server.stop(0);
            dns01_server.stop();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
