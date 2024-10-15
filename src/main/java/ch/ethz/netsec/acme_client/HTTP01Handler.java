package ch.ethz.netsec.acme_client;

import java.io.IOException;
import java.io.OutputStream;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpExchange;

class HTTP01Handler implements HttpHandler {

    public synchronized void setToken(String token) {
        this.token = token;
        System.out.println(String.format("[HTTP01 Handler] update token to \"%s\"", token));
    }

    @Override
    public synchronized void handle(HttpExchange t) throws IOException {
        System.out.println("[HTTP01 Handler] got a request " + t.getRequestURI().toString());
        String response = this.token; // TODO: some proper responding here
        t.sendResponseHeaders(200, response.length());
        OutputStream os = t.getResponseBody();
        os.write(response.getBytes());
        os.close();
    }

    String token = "Ehhhhmm I don't know...";

}
