from src.authorisation.authorisation_service import AuthorisationRequest, verify_arqc

# Test IMK, never a real key
TEST_IMK = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")

# Reason: captured from the emv-card-simulator lib (Visa contactless profile, CVN 18),
# personalised with MK_AC = Option A of TEST_IMK for this PAN/PSN, see tests/fixtures/CaptureArqc.java
CAPTURED_REQUEST = {
    "pan": "4761739001010010",
    "psn": "01",
    "tags": {
        "9F02": "000000001000",
        "9F03": "000000000000",
        "9F1A": "0840",
        "95": "0000000000",
        "5F2A": "0840",
        "9A": "261207",
        "9C": "00",
        "9F37": "12345678",
        "82": "2000",
        "9F36": "00F1",
        "9F10": "06011203A01002",
        "9F26": "6C486E3BA202C98F",
    },
}


def test_verify_arqc_accepts_simulator_cryptogram() -> None:
    """A cryptogram from the simulator card verifies under the IMK that derived its MK_AC."""
    # Arrange
    request = AuthorisationRequest.model_validate(CAPTURED_REQUEST)

    # Act
    verified = verify_arqc(TEST_IMK, request)

    # Assert
    assert verified is True
