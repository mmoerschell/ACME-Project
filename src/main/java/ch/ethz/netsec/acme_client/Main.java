package ch.ethz.netsec.acme_client;

import ch.ethz.netsec.acme_client.DNSServer;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.util.concurrent.TimeUnit;

import ch.ethz.netsec.acme_client.HTTP01Handler;
import ch.ethz.netsec.acme_client.DNS01Handler;

import org.apache.commons.cli.*;

class Main {
    public static void main(String[] args) {
        try {
            // Hint: You may want to start by parsing command line arguments and
            // perform some sanity checks first. The `org.apache.commons.cli`
            // pacakge will suffice.

            /* CL arguments, sanity checks */
            /**
             * POSITIONAL ARGUMENTS
             *
             * Challenge type
             * (required, {dns01 | http01}) indicates which ACME challenge type the client
             * should perform. Valid options are dns01 and http01 for the dns-01 and http-01
             * challenges, respectively.
             *
             * KEYWORD ARGUMENTS
             *
             * --dir DIR_URL
             * (required) DIR_URL is the directory URL of the ACME server that should be
             * used.
             *
             * --record IPv4_ADDRESS
             * (required) IPv4_ADDRESS is the IPv4 address which must be returned by your
             * DNS server for all A-record queries.
             *
             * --domain DOMAIN
             * (required, multiple) DOMAIN is the domain for which to request the
             * certificate. If multiple --domain flags are present, a single certificate for
             * multiple domains should be requested. Wildcard domains have no special flag
             * and are simply denoted by, e.g., *.example.net.
             *
             * --revoke
             * (optional) If present, your application should immediately revoke the
             * certificate after obtaining it. In both cases, your application should start
             * its HTTPS server and set it up to use the newly obtained certificate.
             */

            Options options = new Options();

            // Challenge type is passed without -- prefix. Special care is taken of this,
            // down below.

            // Directory
            options.addRequiredOption(null, "dir", true, "The directory URL of the ACME server that should be used.");

            // IPv4 address
            options.addRequiredOption(null, "record", true,
                    "The IPv4 address which must be returned by the DNS server for all A-record queries.");

            // Domain
            Option domainOption = Option.builder(null)
                    .longOpt("domain")
                    .hasArgs() // Allows multiple arguments
                    // .valueSeparator(' ') // Use space to separate arguments (default behavior)
                    .desc("Specify one or more domains.")
                    .required()
                    .build();
            options.addOption(domainOption);

            // Revoke
            options.addOption(null, "revoke", false, "Immediately revoke the certificate after obtaining it");

            // Parse CL arguments
            CommandLineParser parser = new DefaultParser();
            HelpFormatter formatter = new HelpFormatter();
            try {
                CommandLine cl = parser.parse(options, args);

                // Challenge type
                if (cl.getArgs().length != 1)
                    throw new IllegalArgumentException("Challenge type: expected 'dns01' or 'http01', received "
                            + cl.getArgs().length + " tokens instead.");
                else if (cl.getArgs()[0].equals("dns01"))
                    System.out.println("Running a DNS challenge.");
                else if (cl.getArgs()[0].equals("http01"))
                    System.out.println("Running an HTTP01 challenge.");
                else
                    throw new IllegalArgumentException(
                            "Challenge type: expected 'dns01' or 'http01', received '" + cl.getArgs()[0] + "' instead");

                // Directory
                System.out.println("Directory: " + cl.getOptionValue("dir"));

                // IPv4 address
                System.out.println("IPv4 address: " + cl.getOptionValue("record"));

                // Domain
                System.out.println("Domains:");
                for (String domain : cl.getOptionValues(domainOption))
                    System.out.println("- " + domain);

                // Revoke
                System.out.println("Revoke: " + (cl.hasOption("revoke") ? "yes" : "no"));

            } catch (ParseException | IllegalArgumentException e) {
                System.out.println("Error parsing CL arguments: " + e.getMessage());
                formatter.printHelp("run {dns01 | http01}", options);
                System.exit(1);
            }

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
