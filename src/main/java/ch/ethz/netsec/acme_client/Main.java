package ch.ethz.netsec.acme_client;

import ch.ethz.netsec.acme_client.DNSServer;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.Security;

import javax.net.ssl.*;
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

            /* Starting off with GET directory */
            final HttpClient client = HttpClient.newHttpClient();
            final HttpRequest request = HttpRequest.newBuilder()
                    .uri(new URI(clArgumentsParser.getDirectory()))
                    .GET()
                    .build();
            final HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            System.out.println("Response Code: " + response.statusCode());
            System.out.println("Response: " + response.body());

            http01_server.stop(0);
            dns01_server.stop();

        } catch (SSLHandshakeException e) {
            System.out.println("It's beginning to look a lot like the server has an invalid certificate.");
            System.out.println(e.getMessage());
            System.exit(0);
        } catch (Exception e) {
            e.printStackTrace();
            System.exit(1);
        }
    }
}
