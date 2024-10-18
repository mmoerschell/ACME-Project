package ch.ethz.netsec.acme_client;

import java.io.IOException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

public class ShutdownHandler implements HttpHandler {

    public ShutdownHandler(HttpServer http01, DNSServer dns01, CertificateServer certificateServer,
            HttpServer shutdownHttpServer) throws Exception {
        this.http01 = http01;
        this.shutdownHttpServer = shutdownHttpServer;
        this.dns01 = dns01;
        this.certificateServer = certificateServer;
        System.out.println("[Shutdown server] Initiated");
    }

    private final HttpServer http01, shutdownHttpServer;
    private final DNSServer dns01;
    private final CertificateServer certificateServer;

    @Override
    public synchronized void handle(HttpExchange exchange) throws IOException {
        System.out.println("[Shutdown server] request for " + exchange.getRequestURI().toString().trim());
        exchange.getResponseHeaders().add("Content-Type", "text/plain");
        exchange.sendResponseHeaders(200, -1);
        try {
            Thread.sleep(3000);
        } catch (InterruptedException e) {
            System.out.println("[Shutdown server] did not sleep too well");
        }
        System.out.println("[Shutdown server] tearing other servers down");
        http01.stop(0);
        dns01.stop();
        certificateServer.stop();
        shutdownHttpServer.stop(0);
        System.out.println(Utilities.CHECKMARK + " done.");
        System.exit(0);
    }

}
