import emvcardsimulator.api.ApduScript;
import emvcardsimulator.api.EmvCard;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.YearMonth;

// Visa contactless (qVSDC) probe: personalises the card exactly like pay-client's CardPersonaliser.kt (Visa AID,
// online-only) from a POST /cards response, then taps twice and prints
// each GPO response, whose 9F26 is a CVN 18 ARQC.
// Run: java -cp <emv-card-simulator-lib.jar>:<jcardsim.jar> CaptureArqc.java <pan> <psn> <expiry YYMM> <mk_ac>
// Test card #1 of the test IMK 0123456789ABCDEFFEDCBA9876543210:
//   4761739001010010 01 2912 2F02C8B0E9CBC7B05B5167F7A1CDE6E5
public class CaptureArqc {
    static final String SIM_AID = "AF FF FF FF FF 12 34";
    static final String VISA_AID = "A0 00 00 00 03 10 10";
    static final String[] PROFILE_SCRIPTS = {
        "test/card_setup_ppse_apdus.yaml",
        "test/card_setup_app_apdus.yaml",
        "test/card_setup_app_visa_contactless_apdus.yaml",
    };

    static byte[] hex(String s) {
        s = s.replace(" ", "");
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02X", x));
        return sb.toString();
    }

    static String tag(String tag, String value) {
        return String.format("80 01 %s %02X %s", tag, value.length() / 2, value);
    }

    static String script(String... reqs) {
        StringBuilder sb = new StringBuilder();
        for (String req : reqs) sb.append("- req: '").append(req).append("'\n  res: '90 00'\n");
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        String pan = args[0], psn = args[1], expiry = args[2], mkAc = args[3];
        EmvCard card = new EmvCard(EmvCard.PROTOCOL_CONTACTLESS);
        for (String name : PROFILE_SCRIPTS) {
            try (InputStream in = ApduScript.class.getResourceAsStream("/emvcardsimulator/scripts/" + name)) {
                String text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                card.personalize(ApduScript.parse(text.replace(SIM_AID, VISA_AID)));
            }
        }
        int expiryDay = YearMonth.of(2000 + Integer.parseInt(expiry.substring(0, 2)), Integer.parseInt(expiry.substring(2)))
            .atEndOfMonth().getDayOfMonth();
        String track2 = pan + "D" + expiry + "221" + "09999";
        if (track2.length() % 2 == 1) track2 += "F";
        card.personalize(ApduScript.parse(script(
            "00 A4 04 00 07 " + VISA_AID,
            "80 00 00 07 10 " + mkAc,
            "80 00 00 08 01 02",
            "80 00 00 19 02 01 12",
            tag("00 5A", pan),
            tag("5F 34", psn),
            tag("5F 24", expiry + String.format("%02d", expiryDay)),
            tag("00 57", track2),
            tag("00 82", "0000"),
            "80 02 00 01 10 00 82 00 94 00 57 9F 10 9F 26 9F 27 9F 36 9F 6C",
            tag("00 94", "18010100"),
            "80 03 01 1C 12 5F 24 00 5A 5F 34 9F 07 00 8E 9F 0D 9F 0E 9F 0F 5F 28")));
        // PDOL: 9F66 TTQ, 9F02, 9F03, 9F1A, 95, 5F2A, 9A, 9C, 9F37
        String pdol = "36004000" + "000000001000" + "000000000000" + "0840" + "0000000000" + "0840" + "261207" + "00" + "12345678";
        // Two taps, the second one's ATC is one higher (replay protection fixtures)
        for (int tap = 1; tap <= 2; tap++) {
            System.out.println("PPSE " + hex(card.transmit(hex("00A404000E325041592E5359532E444446303100"))));
            System.out.println("SEL  " + hex(card.transmit(hex("00A4040007A000000003101000"))));
            System.out.println("GPO  " + hex(card.transmit(hex("80A8000023" + "8321" + pdol + "00"))));
            System.out.println("REC  " + hex(card.transmit(hex("00B2011C00"))));
        }
    }
}
