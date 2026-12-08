package org.example;

import android.nfc.cardemulation.HostApduService;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import javax.smartcardio.*;

/**
 * Stand-in for the PC/SC channel: every command APDU is handed to the phone's HCE service
 * (processCommandApdu) in this JVM. Like the JDK's PC/SC channel, it answers SW1=0x61 by
 * issuing GET RESPONSE (00 C0 00 00 xx) itself and returns the concatenated data.
 */
public class FakeNfcChannel extends CardChannel {
    public static final class Exchange {
        public int ins, sw;
        /** command APDUs carrying data, their data bytes; response APDUs carrying data, their data bytes */
        public int cmdChunks, cmdData, rspChunks, rspData;
        /** GET RESPONSE commands sent, of which answered with an empty 61xx (phone still signing) */
        public int getResponses, polls;
    }
    private final HostApduService phone;
    public final List<Exchange> log = new ArrayList<>();
    /** Every command APDU handed to transmit(), in order (GET RESPONSE commands issued by this class are not included). */
    public final List<byte[]> sent = new ArrayList<>();
    private Exchange cur;
    /** Optional hook used by the negative tests to corrupt a response before the Reader sees it. */
    public java.util.function.BiFunction<Integer, byte[], byte[]> tamper;

    public FakeNfcChannel(HostApduService phone) { this.phone = phone; }

    @Override public ResponseAPDU transmit(CommandAPDU command) throws CardException {
        byte[] cmd = command.getBytes();
        sent.add(cmd.clone());
        int ins = cmd[1] & 0xFF;
        if (cur == null || cur.ins != ins || cur.sw != 0) { cur = new Exchange(); cur.ins = ins; log.add(cur); }
        cur.cmdChunks++; cur.cmdData += Math.max(0, cmd.length - 6);
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        byte[] rsp = phone.processCommandApdu(cmd, null);
        boolean last = (cmd[2] & 0xFF) != 0x10;
        for (int k = 0; ; k++) {
            if (k >= 256) throw new CardException("Number of response iterations exceeded maximum 256");
            if (rsp == null || rsp.length < 2) throw new CardException("phone returned no status word");
            int sw1 = rsp[rsp.length - 2] & 0xFF, sw2 = rsp[rsp.length - 1] & 0xFF;
            if (rsp.length > 2) { cur.rspChunks++; cur.rspData += rsp.length - 2; }
            data.write(rsp, 0, rsp.length - 2);
            if (sw1 == 0x61) {
                if (rsp.length == 2) cur.polls++;
                byte[] get = {cmd[0], (byte) 0xC0, 0, 0, (byte) sw2};
                cur.getResponses++;
                rsp = phone.processCommandApdu(get, null);
                continue;
            }
            byte[] body = data.toByteArray();
            if (tamper != null) body = tamper.apply(ins, body);
            if (last) cur.sw = (sw1 << 8) | sw2;
            byte[] full = new byte[body.length + 2];
            System.arraycopy(body, 0, full, 0, body.length);
            full[body.length] = (byte) sw1; full[body.length + 1] = (byte) sw2;
            return new ResponseAPDU(full);
        }
    }
    @Override public Card getCard() { return null; }
    @Override public int getChannelNumber() { return 0; }
    @Override public int transmit(ByteBuffer c, ByteBuffer r) { throw new UnsupportedOperationException(); }
    @Override public void close() { }
}
