package ch.ethz.netsec.acme_client;

import ch.ethz.netsec.acme_client.DNSHandler;
import ch.ethz.netsec.acme_client.jws.Base64URL;
import ch.ethz.netsec.acme_client.jws.Thumbprint;

import java.net.InetAddress;

import org.xbill.DNS.Message;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Flags;
import org.xbill.DNS.DClass;

import java.util.List;
import java.util.ArrayList;

class DNS01Handler implements DNSHandler {

    public DNS01Handler(String record, Thumbprint thumbprint) {
        System.out.println("[DNS01 Handler] set up, will always point to " + record);
        this.record = record;
        this.thumbprint = thumbprint;
    }

    public synchronized void addTokens(List<String> tokens) {
        for (String token: tokens) {
            final String asOneWould = token + "." + Base64URL.encode(thumbprint.getDigest());
            txtRecords.add(Base64URL.encode(Thumbprint.digest(asOneWould)));
        }
    }

    public synchronized Message handle(Message query) {
        Message reply = new Message(query.getHeader().getID());
        reply.getHeader().setFlag(Flags.QR);
        reply.addRecord(query.getQuestion(), Section.QUESTION);


        System.out.println("[DNS01 Handler] query: " + query.getQuestion().toString());
        try {
            if (query.getQuestion().getType() == 16) {
                // TXT
                for (String txt: txtRecords) {
                    reply.addRecord(
                        new TXTRecord(
                                query.getQuestion().getName(),
                                DClass.IN,
                                300L,
                                txt),
                        Section.ANSWER);
                }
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
    private final Thumbprint thumbprint;
    private final ArrayList<String> txtRecords = new ArrayList<>();

}
