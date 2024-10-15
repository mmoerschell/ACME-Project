package ch.ethz.netsec.acme_client;

import ch.ethz.netsec.acme_client.DNSServer;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.Security;
import java.util.ArrayList;
import java.util.Optional;
import javax.net.ssl.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Characters;

import ch.ethz.netsec.acme_client.HTTP01Handler;
import ch.ethz.netsec.acme_client.jws.RS256;
import ch.ethz.netsec.acme_client.jws.RS256Wrapper;
import ch.ethz.netsec.acme_client.DNS01Handler;

class Main {
    public static void main(String[] args) {
        try {
            // Hint: You may want to start by parsing command line arguments and
            // perform some sanity checks first. The `org.apache.commons.cli`
            // pacakge will suffice.

            // Register Bouncy Castle as a provider.
            Security.addProvider(new BouncyCastleProvider());

            // Have a GSON instance ready
            final Gson gson = new Gson();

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

            System.out.println("------------------------------------------------------------------------");

            /* Servers */

            HttpServer http01_server = HttpServer.create(new InetSocketAddress("0.0.0.0", 5002), 0); // challenge server
            HTTP01Handler http01Handler = new HTTP01Handler();
            http01_server.createContext("/", http01Handler);
            DNS01Handler dns01Handler = new DNS01Handler(clArgumentsParser.getIPv4Address());
            DNSServer dns01_server = new DNSServer(new InetSocketAddress("0.0.0.0", 10053), dns01Handler);
            // Hint: You will need more HTTP servers

            http01_server.start();
            dns01_server.start();

            // Your code should go here

            /* HTTP client, request/response used for communication with ACME server */

            final HttpClient client = HttpClient.newHttpClient();
            HttpRequest request = null;
            HttpResponse<String> response = null;
            RS256Wrapper rs256Wrapper = new RS256Wrapper();


            // ACTION: Get directory     GET  directory                  200
            request = HttpRequest.newBuilder()
                    .uri(new URI(clArgumentsParser.getDirectory()))
                    .GET()
                    .build();
            response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200)
            throw new RuntimeException("GET directory, got response code " + response.statusCode());
            final ACME_Directory directory = gson.fromJson(response.body(), ACME_Directory.class);
            System.out.println(Utilities.CHECKMARK + " directory");

            // ACTION: Get nonce         HEAD newNonce                   200
            request = HttpRequest.newBuilder()
                    .uri(new URI(directory.newNonce))
                    .method("HEAD", HttpRequest.BodyPublishers.noBody())
                    .build();
            response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200)
                throw new RuntimeException("HEAD newNonce, got response code " + response.statusCode());
            String nonce = response.headers().firstValue("replay-nonce").get();
            System.out.println(Utilities.CHECKMARK + " nonce: " + nonce);

            // ACTION: Create account    POST newAccount                 201 -> account
            JsonObject accountManagement = new JsonObject();
            accountManagement.addProperty("termsOfServiceAgreed", true);
            String accountManagementBody = rs256Wrapper.produce(Optional.empty(), nonce, directory.newAccount, accountManagement.toString());
            request = HttpRequest.newBuilder()
                    .uri(new URI(directory.newAccount))
                    .header("Content-Type", "application/jose+json")
                    .POST(HttpRequest.BodyPublishers.ofString(accountManagementBody))
                    .build();
            response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 201)
                throw new RuntimeException("POST newAccount, got response code " + response.statusCode());
            nonce = response.headers().firstValue("replay-nonce").get(); // update nonce
            final String kid = response.headers().firstValue("Location").get();
            System.out.println(Utilities.CHECKMARK + " new account: " + kid);

            // ACTION: Submit order      POST newOrder                   201 -> order
            JsonObject newOrder = new JsonObject();
            JsonArray newOrderDomains = new JsonArray();
            for (String domain: clArgumentsParser.getDomains()) {
                JsonObject newDomain = new JsonObject();
                newDomain.addProperty("type", "dns");
                newDomain.addProperty("value", domain);
                newOrderDomains.add(newDomain);
            }
            newOrder.add("identifiers", newOrderDomains);
            String newOrderBody = rs256Wrapper.produce(Optional.of(kid), nonce, directory.newOrder, newOrder.toString());
            request = HttpRequest.newBuilder()
                    .uri(new URI(directory.newOrder))
                    .header("Content-Type", "application/jose+json")
                    .POST(HttpRequest.BodyPublishers.ofString(newOrderBody))
                    .build();
            response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 201)
                throw new RuntimeException("POST newOrder, got response code " + response.statusCode() + " " + response.body());
            nonce = response.headers().firstValue("replay-nonce").get(); // update nonce
            JsonObject newOrderResponse = JsonParser.parseString(response.body()).getAsJsonObject();
            final String finalizeUrl = newOrderResponse.get("finalize").getAsString();
            ArrayList<String> authorizationUrls = new ArrayList<>();
            for (JsonElement e: newOrderResponse.getAsJsonArray("authorizations"))
                authorizationUrls.add(e.getAsString());
            if (clArgumentsParser.getDomains().length != authorizationUrls.size())
                throw new RuntimeException(String.format("%d domains vs. %d authorization links mismatch", clArgumentsParser.getDomains().length, authorizationUrls.size()));
            System.out.println(Utilities.CHECKMARK + " new order");

            // ACTION: Fetch challenges  POST-as-GET order's             200
            //                           authorization urls
            ArrayList<String> authorizationChallengeUrls = new ArrayList<>();
            ArrayList<String> challengeTokens = new ArrayList<>();
            for (int i = 0; i < clArgumentsParser.getDomains().length; ++i)
            {
                // final String domain = clArgumentsParser.getDomains()[i];
                final String authUrl = authorizationUrls.get(i);
                request = HttpRequest.newBuilder()
                        .uri(new URI(authUrl))
                        .header("Content-Type", "application/jose+json")
                        .POST(HttpRequest.BodyPublishers.ofString(rs256Wrapper.produce(Optional.of(kid), nonce, authUrl, "")))
                        .build();
                response = client.send(request, HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() != 200)
                    throw new RuntimeException("POST-as-GET, order authorization, got " + response.statusCode() + " " + response.body());
                nonce = response.headers().firstValue("replay-nonce").get(); // update nonce
                JsonObject fetchChallengesResponse = JsonParser.parseString(response.body()).getAsJsonObject();
                boolean flag = false;
                for (JsonElement e: fetchChallengesResponse.getAsJsonArray("challenges")) {
                    JsonObject o = e.getAsJsonObject();
                    if (clArgumentsParser.isDNSChallenge() && o.get("type").getAsString().equals("dns-01")) {
                        authorizationChallengeUrls.add(o.get("url").getAsString());
                        challengeTokens.add(o.get("token").getAsString());
                        flag = true;
                    } else if (clArgumentsParser.isHTTPChallenge() && o.get("type").getAsString().equals("http-01")) {
                        authorizationChallengeUrls.add(o.get("url").getAsString());
                        challengeTokens.add(o.get("token").getAsString());
                        flag = true;
                    }
                }
                System.out.println(response.body());
                if (!flag)
                    throw new RuntimeException("Could not find desired challenge type: " + response.body());
            }
            System.out.println(Utilities.CHECKMARK + String.format(" fetch challenges (%d)", clArgumentsParser.getDomains().length));

            // ACTION: Respond to        POST authorization challenge    200
            //         challenges        urls
            for (int i = 0; i < clArgumentsParser.getDomains().length; ++i) {
                final String domain = clArgumentsParser.getDomains()[i];
                System.out.println("Authorization URL: " + authorizationUrls.get(i));
                System.out.println("Authorization challenge URL: " + authorizationChallengeUrls.get(i));
                // Give token to HTTP server
                // TODO: make this whole thing parallel, use hashmaps
                http01Handler.setToken(challengeTokens.get(i));
                // Indicate to server that we are ready
                JsonObject authorizationChallengePayload = new JsonObject();
                JsonObject authorizationChallengePayloadIdentifier = new JsonObject();
                authorizationChallengePayloadIdentifier.addProperty("type", "dns");
                authorizationChallengePayloadIdentifier.addProperty("value", domain);
                authorizationChallengePayload.add("identifier", authorizationChallengePayloadIdentifier);
                request = HttpRequest.newBuilder()
                        .uri(new URI(authorizationChallengeUrls.get(i)))
                        .header("Content-Type", "application/jose+json")
                        .POST(HttpRequest.BodyPublishers.ofString(rs256Wrapper.produce(Optional.of(kid), nonce, authorizationChallengeUrls.get(i), authorizationChallengePayload.toString())))
                        .build();
                response = client.send(request, HttpResponse.BodyHandlers.ofString());
                // TODO: reject bad responses
                System.out.println(response.statusCode());
                System.out.println(response.body());
                nonce = response.headers().firstValue("replay-nonce").get(); // update nonce
                Thread.sleep(2000);
            }



            // ACTION: Poll for status   POST-as-GET order               200
            // ACTION: Finalize order    POST order's finalize url       200
            // ACTION: Poll for status   POST-as-GET order               200
            // ACTION: Download          POST-as-GET order's             200
            //         certificate       certificate url

            http01_server.stop(0);
            dns01_server.stop();

        } catch (SSLHandshakeException e) {
            // SSL problems
            System.out.println("SSL issues. Invalid server certificate?");
            System.out.println(e.getMessage());
            System.exit(0);
        } catch (RuntimeException e) {
            // Protocol issues
            System.out.println("Error: " + e.getMessage());
            System.exit(0);
        } catch (Exception e) {
            // Other
            e.printStackTrace();
            System.exit(1);
        }
    }
}
