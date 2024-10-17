package ch.ethz.netsec.acme_client;

import fi.iki.elonen.NanoHTTPD;

import com.sun.net.httpserver.HttpServer;

public class ShutdownServer extends NanoHTTPD {

    public ShutdownServer(HttpServer http01, DNSServer dns01, CertificateServer certificateServer) throws Exception {
        super(5003); // as per project description
        this.http01 = http01;
        this.dns01 = dns01;
        this.certificateServer = certificateServer;
    }

    private final HttpServer http01;
    private final DNSServer dns01;
    private final CertificateServer certificateServer;

    @Override
    public Response serve(IHTTPSession session) {
        System.out.println("[Shutdown server] Just saw a request");
        http01.stop(0);
        dns01.stop();
        certificateServer.stop();
        Response response = newFixedLengthResponse(Response.Status.OK, NanoHTTPD.MIME_PLAINTEXT, "");

        // Stop shutdown server itself after short dely
        selfdestruction = new Thread(() -> {
            try {
                Thread.sleep(3000);
            } catch (InterruptedException e) {
                e.printStackTrace();
            }
            this.stop();
            System.out.println("[Shutdown server] Stopped.");
        });
        selfdestruction.start();

        // Send response while we can
        return response;
    }

    private Thread selfdestruction = null;

}
