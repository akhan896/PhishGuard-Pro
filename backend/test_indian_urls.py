"""
test_indian_urls.py — Test PhishGuard against 50 curated Indian phishing URLs.

Targets: SBI, HDFC, IRCTC, Paytm, PhonePe, UIDAI/Aadhaar, Income Tax portal.
Each URL is expected to be flagged as phishing (verdict != 'safe').

Usage:
  python test_indian_urls.py
"""

import sys
import logging
from pathlib import Path

logging.basicConfig(level=logging.WARNING)
sys.path.insert(0, str(Path(__file__).parent))

INDIAN_PHISHING_URLS = [
    # SBI (10)
    "http://sbi-online-verify.tk/login",
    "http://sbionline.kyc-update.xyz/secure",
    "http://192.168.0.5/sbi/netbanking/login.php",
    "http://sbi.update-account.ml/confirm",
    "http://sbiyonobanklogin.top/signin",
    "http://sbi-onlinesbi.cf/update-password",
    "http://sbicredit.pw/card-verify",
    "http://sbi-alert.gq/account-suspended",
    "http://www.sbi-netbanking.in.cc/login",
    "http://sbi-customer-care.xyz/callback",

    # HDFC (8)
    "http://hdfc-kyc-verify.tk/update",
    "http://hdfcbank.secure-login.ml/signin",
    "http://www.hdfc.updatekyc.xyz/",
    "http://hdfc-netbanking.cf/password-reset",
    "http://hdfc-alerts.gq/urgent-verify",
    "http://hdfcbankkyc.top/customer-update",
    "http://hdfcsecure.pw/card-blocked",
    "http://hdfc-online.su/login",

    # ICICI / Axis (4)
    "http://icicibank-verify.tk/login",
    "http://axisbank.secure-update.ml/account",
    "http://icici-kyc.xyz/update-now",
    "http://axis-netbanking.cf/signin",

    # IRCTC (6)
    "http://irctc-refund.tk/claim?token=abc123",
    "http://irctcticket.xyz/booking-cancel",
    "http://irctc-e-ticket.ml/login",
    "http://irctcrecharge.cf/refund-now",
    "http://www.irctconline.pw/passenger-verify",
    "http://irctc-helpdesk.gq/complaint",

    # Paytm (5)
    "http://paytm-wallet.tk/kyc-verify",
    "http://paytm-blocked.ml/reactivate",
    "http://www.paytm-kyc.xyz/now",
    "http://paytm.secure-otp.cf/verify",
    "http://paytm-cashback.pw/claim",

    # PhonePe / BHIM (5)
    "http://phonepe-update.tk/new-pin",
    "http://phonepe-kyc.ml/verify-now",
    "http://bhim-upi.xyz/account-blocked",
    "http://phonepe-alert.gq/reactivate",
    "http://bhimupi-verify.top/login",

    # UIDAI / Aadhaar (6)
    "http://uidai-aadhaar.tk/update-biometrics",
    "http://aadhaar-link.xyz/mobile-update",
    "http://uidai-verify.ml/enroll",
    "http://aadhaar-kyc.cf/new-card",
    "http://uidaionline.pw/e-aadhaar",
    "http://aadhaarcard.gq/download",

    # Income Tax (6)
    "http://incometax-refund.tk/claim",
    "http://efiling-incometax.ml/login",
    "http://incometaxindia.xyz/refund-now",
    "http://income-tax.cf/pan-update",
    "http://itr-efiling.gq/file-now",
    "http://incometax-portal.pw/return",
]

assert len(INDIAN_PHISHING_URLS) == 50, f"Expected 50 URLs, got {len(INDIAN_PHISHING_URLS)}"


def run_tests():
    from ensemble import get_ensemble
    ensemble = get_ensemble()

    passed = 0
    failed = 0
    fail_list = []

    print("=" * 70)
    print("PhishGuard Pro — Indian Phishing URL Test Suite (50 URLs)")
    print("=" * 70)
    print(f"{'#':<4} {'URL':<55} {'Verdict':<12} {'Conf':>6} {'PASS?'}")
    print("-" * 70)

    for i, url in enumerate(INDIAN_PHISHING_URLS, 1):
        try:
            result = ensemble.predict(url)
            verdict    = result["verdict"]
            confidence = result["confidence"]
            is_pass    = verdict != "safe"

            if is_pass:
                passed += 1
                status = "✓ PASS"
            else:
                failed += 1
                status = "✗ FAIL"
                fail_list.append((i, url, verdict, confidence))

            display_url = url[:52] + "…" if len(url) > 55 else url
            print(f"{i:<4} {display_url:<55} {verdict:<12} {confidence:>6.3f}  {status}")

        except Exception as e:
            failed += 1
            print(f"{i:<4} {url[:52]}… ERROR: {e}")
            fail_list.append((i, url, "ERROR", 0.0))

    print("=" * 70)
    print(f"\nResults: {passed}/50 PASSED  |  {failed}/50 FAILED")
    print(f"Detection Rate: {passed/50*100:.1f}%")

    if fail_list:
        print("\nFailed URLs:")
        for idx, u, v, c in fail_list:
            print(f"  [{idx}] {u} → {v} ({c:.3f})")

    print()
    return passed, failed


if __name__ == "__main__":
    passed, failed = run_tests()
    sys.exit(0 if failed == 0 else 1)
