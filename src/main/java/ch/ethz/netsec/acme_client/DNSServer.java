package ch.ethz.netsec.acme_client;

import ch.ethz.netsec.acme_client.DNSHandler;
import java.net.SocketAddress;
import java.net.DatagramSocket;
import java.net.DatagramPacket;
import java.net.SocketException;
import java.io.IOException;

import org.xbill.DNS.Message;

class DNSServer {
    private Thread thread = null;
    private volatile boolean running = false;

    // This is safe since the max UDP payload is 508 bytes
    private static final int UDP_SIZE = 512;
    private final DNSHandler handler;
    private final DatagramSocket socket;

    DNSServer(SocketAddress addr, DNSHandler handler) throws SocketException {
        this.socket = new DatagramSocket(addr);
        this.handler = handler;
    }

    public void start() {
        running = true;
        thread = new Thread(() -> {
            try {
                serve();
            } catch (SocketException e) {
                // This can be ignored as it's triggered when the socket is closed
                // while we're reading the next packet.
            } catch (IOException e) {
                stop();
                throw new RuntimeException(e);
            }
        });
        thread.start();
    }

    public void stop() {
        if (!running) {
            return;
        }

        running = false;
        thread.interrupt();
        socket.close();
        thread = null;
    }

    private void serve() throws IOException {
        while (running) {
            DatagramPacket packet = new DatagramPacket(new byte[UDP_SIZE], UDP_SIZE);
            socket.receive(packet);

            Message query = new Message(packet.getData());
            Message reply = handler.handle(query);

            byte[] res = reply.toWire();
            DatagramPacket outdp = new DatagramPacket(res, res.length, packet.getAddress(), packet.getPort());
            socket.send(outdp);
        }
    }
}
