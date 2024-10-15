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

    public DNS01Handler(String record) {
        System.out.println("[DNS01 Handler] set up, will always point to " + record);
        this.record = record;
    }

    public Message handle(Message query) {
        Message reply = new Message(query.getHeader().getID());
        reply.getHeader().setFlag(Flags.QR);
        reply.addRecord(query.getQuestion(), Section.QUESTION);


        System.out.println("[DNS01 Handler] got a query: " + query.getQuestion().toString());
        try {
            if (query.getQuestion().getType() == 16) {
                // TXT
                // TODO: respond to DNS challenges
            } else {
                // The actual DNS record in the response is defined here
                // A
                reply.addRecord(
                        new ARecord(
                                query.getQuestion().getName(),
                                DClass.IN,
                                3600,
                                InetAddress.getByName(record)),
                        Section.ANSWER);
            }
        } catch (Exception e) {
        }

        return reply;
    }

    private final String record;

}
