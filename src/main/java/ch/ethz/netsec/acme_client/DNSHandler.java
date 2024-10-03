package ch.ethz.netsec.acme_client;

import org.xbill.DNS.Message;

interface DNSHandler {
    Message handle(Message query);
}
