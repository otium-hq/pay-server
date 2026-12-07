import emvcardsimulator.api.ApduScript;
import emvcardsimulator.api.EmvCard;

// Visa contactless (qVSDC) probe: prints the GPO response, whose 9F26 is a CVN 18 ARQC.
// Run: java -cp <emv-card-simulator-lib.jar>:<jcardsim.jar> CaptureArqc.java <MK_AC hex> <PAN hex> <PSN hex>
// MK_AC is Option A of the test IMK 0123456789ABCDEFFEDCBA9876543210 for PAN 4761739001010010, PSN 01:
// 2F02C8B0E9CBC7B05B5167F7A1CDE6E5
public class CaptureArqc {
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

    public static void main(String[] args) throws Exception {
        String mkAc = args[0], pan = args[1], psn = args[2], cvn = "01 12";
        EmvCard card = new EmvCard(EmvCard.PROTOCOL_CONTACTLESS);
        card.personalize(ApduScript.bundled("test/card_setup_ppse_apdus.yaml"));
        card.personalize(ApduScript.bundled("test/card_setup_app_apdus.yaml"));
        card.personalize(ApduScript.bundled("test/card_setup_app_visa_contactless_apdus.yaml"));
        String y = "- req: '00 A4 04 00 07 AF FF FF FF FF 12 34'\n  res: '90 00'\n"
                + "- req: '80 00 00 07 10 " + mkAc + "'\n  res: '90 00'\n"
                + "- req: '80 01 00 5A 08 " + pan + "'\n  res: '90 00'\n"
                + "- req: '80 01 5F 34 01 " + psn + "'\n  res: '90 00'\n"
                + "- req: '80 00 00 08 01 02'\n  res: '90 00'\n"
                + (cvn.isEmpty() ? "" : "- req: '80 00 00 19 02 " + cvn + "'\n  res: '90 00'\n");
        card.personalize(ApduScript.parse(y));
        System.out.println("PPSE " + hex(card.transmit(hex("00A404000E325041592E5359532E444446303100"))));
        System.out.println("SEL  " + hex(card.transmit(hex("00A4040007AFFFFFFFFF123400"))));
        // PDOL: 9F66 TTQ, 9F02, 9F03, 9F1A, 95, 5F2A, 9A, 9C, 9F37
        String pdol = "36004000" + "000000001000" + "000000000000" + "0840" + "0000000000" + "0840" + "261207" + "00" + "12345678";
        System.out.println("GPO  " + hex(card.transmit(hex("80A8000023" + "8321" + pdol + "00"))));
    }
}
