package ch.ethz.netsec.acme_client;

import ch.ethz.netsec.acme_client.DNSHandler;

import java.net.InetAddress;

import org.xbill.DNS.Message;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Flags;
import org.xbill.DNS.DClass;

class DNS01Handler implements DNSHandler {

    public DNS01Handler(String ipToRespondWith) {
        System.out.println("[DNS01 Handler] set up, will always point to " + ipToRespondWith);
        ip = ipToRespondWith;
        token = "No clue";
    }

    public synchronized void updateToken(String token) {
        this.token = token;
    }

    public synchronized Message handle(Message query) {
        Message reply = new Message(query.getHeader().getID());
        reply.getHeader().setFlag(Flags.QR);
        reply.addRecord(query.getQuestion(), Section.QUESTION);

        // TODO: respond to DNS challenges

        System.out.println("[DNS01 Handler] got a query: " + query.getQuestion().toString());
        try {
            // The actual DNS record in the response is defined here
            if (query.getQuestion().getType() == 1) {
                // A
                reply.addRecord(
                        new ARecord(
                                query.getQuestion().getName(),
                                DClass.IN,
                                3600,
                                InetAddress.getByName(ip)),
                        Section.ANSWER);
            }
            else if (query.getQuestion().getType() == 16) {
                // TXT
                reply.addRecord(
                        new TXTRecord(query.getQuestion().getName(), DClass.IN, 3600L, token),
                        Section.ANSWER);
            } else {
                System.err.println("Unknown query type code " + query.getQuestion().getType());
            }
        } catch (Exception e) {
        }

        return reply;
    }

    private final String ip;
    private String token;

}
