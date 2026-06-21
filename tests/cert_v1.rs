// Copyright 2021 Brian Smith.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
//
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHORS DISCLAIM ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR
// ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
// ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
// OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

use core::time::Duration;

use pki_types::{CertificateDer, UnixTime};
use rustls_aws_lc_rs::ALL_VERIFICATION_ALGS;
use webpki::{ExtendedKeyUsage, PathBuilder, anchor_from_trusted_cert};

#[test]
fn test_cert_v1_parses() {
    // Check with `openssl x509 -text -noout -in cert_v1.der -inform DER`
    // to verify this is a correct version 1 certificate.
    let ca = CertificateDer::from(&include_bytes!("cert_v1.der")[..]);

    // v1 end-entity certificates should parse successfully.
    assert!(webpki::EndEntityCert::try_from(&ca).is_ok());
}

/* Verify a chain rooted at a v3 root with a v1 intermediate and v1 EE.
 * This exercises support for v1 certificates in intermediate CA role. */
#[cfg(feature = "alloc")]
#[test]
fn v1_intermediate_chain() {
    let ee: &[u8] = include_bytes!("v1_pki/ee.der");
    let intermediate = CertificateDer::from(&include_bytes!("v1_pki/intermediate.der")[..]);
    let ca = CertificateDer::from(&include_bytes!("v1_pki/ca.der")[..]);

    let anchors = [anchor_from_trusted_cert(&ca).unwrap()];
    let intermediates = &[intermediate];
    let builder = PathBuilder::new(
        intermediates,
        None,
        &ExtendedKeyUsage::SERVER_AUTH,
        ALL_VERIFICATION_ALGS,
        &anchors,
    );

    // 2020-02-21T04:00:00Z, within validity of both intermediate and EE.
    let time = UnixTime::since_unix_epoch(Duration::from_secs(1_582_262_400));
    let ee = CertificateDer::from(ee);
    let cert = webpki::EndEntityCert::try_from(&ee).unwrap();
    builder
        .build(&cert, time)
        .expect("v1 intermediate chain should verify");
}
