package ch.ethz.netsec.acme_client;

import org.apache.commons.cli.CommandLine;
import org.apache.commons.cli.CommandLineParser;
import org.apache.commons.cli.DefaultParser;
import org.apache.commons.cli.HelpFormatter;
import org.apache.commons.cli.Option;
import org.apache.commons.cli.Options;
import org.apache.commons.cli.ParseException;

public class CLArgumentsParser {

    public CLArgumentsParser(String[] args) {
        this.args = args;
    }

    public boolean tryParse() {
        /**
         * POSITIONAL ARGUMENTS, as per project description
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
                .hasArgs()
                .desc("Specify one or more domains.")
                .required()
                .build();
        options.addOption(domainOption);

        // Revoke
        options.addOption(null, "revoke", false, "Immediately revoke the certificate after obtaining it.");

        // Parse CL arguments
        CommandLineParser parser = new DefaultParser();
        HelpFormatter formatter = new HelpFormatter();
        try {
            cl = parser.parse(options, args);
            // Special care for challenge type
            if (cl.getArgs().length != 1)
                throw new IllegalArgumentException("Challenge type: expected 'dns01' or 'http01', received "
                        + cl.getArgs().length + " tokens instead.");
            if (!cl.getArgs()[0].equals("dns01") && !cl.getArgs()[0].equals("http01"))
                throw new IllegalArgumentException(
                        "Challenge type: expected 'dns01' or 'http01', received '" + cl.getArgs()[0] + "' instead");
        } catch (ParseException | IllegalArgumentException e) {
            System.out.println("Error parsing CL arguments: " + e.getMessage());
            formatter.printHelp("run {dns01 | http01}", options);
            return false;
        }

        return true;
    }

    // All the methods below assume parsing succeeded!

    public boolean isDNSChallenge() {
        return cl.getArgs()[0].equals("dns01");
    }

    public boolean isHTTPChallenge() {
        return cl.getArgs()[0].equals("http01");
    }

    public String getDirectory() {
        return cl.getOptionValue("dir");
    }

    // Record
    public String getIPv4Address() {
        return cl.getOptionValue("record");
    }

    public String[] getDomains() {
        return cl.getOptionValues("domain");
    }

    public boolean hasRevoke() {
        return cl.hasOption("revoke");
    }

    private final String[] args;
    private CommandLine cl = null;

}
