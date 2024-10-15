package ch.ethz.netsec.acme_client;

import java.io.IOException;
import java.io.OutputStream;
import java.util.HashMap;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpExchange;

class HTTP01Handler implements HttpHandler {

    public synchronized void addToken(String token) {
        System.out.println(String.format("[HTTP01 Handler] add token %s", token));
        tokens.put(token, token); // TODO: compute thumbprint
    }

    @Override
    public synchronized void handle(HttpExchange t) throws IOException {
        String url = t.getRequestURI().toString().trim();
        if (url.endsWith("/"))
            url = url.substring(0, url.length() - 1);
        final String[] urlSplit = url.split("/");
        final String token = urlSplit[urlSplit.length - 1];
        System.out.println("[HTTP01 Handler] got a request " + url);
        System.out.println("[HTTP01 Handler] token " + token);
        String thumbprint = tokens.get(token);
        if (thumbprint == null) {
            System.out.println("[HTTP01 Handler] SUSPICIOUS: no entry for this token!!");
            thumbprint = "noluck";
        }
        String response = thumbprint;
        t.getResponseHeaders().add("Content-Type", "application/octet-stream");
        t.sendResponseHeaders(200, response.length());
        OutputStream os = t.getResponseBody();
        os.write(response.getBytes());
        os.close();
    }

    private HashMap<String, String> tokens = new HashMap<>();

}
