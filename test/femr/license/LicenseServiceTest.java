/*
     fEMR - fast Electronic Medical Records
     Copyright (C) 2014  Team fEMR
     fEMR is free software: you can redistribute it and/or modify
     it under the terms of the GNU General Public License as published by
     the Free Software Foundation, either version 3 of the License, or
     (at your option) any later version.
     fEMR is distributed in the hope that it will be useful,
     but WITHOUT ANY WARRANTY; without even the implied warranty of
     MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
     GNU General Public License for more details.
     You should have received a copy of the GNU General Public License
     along with fEMR.  If not, see <http://www.gnu.org/licenses/>. If
     you have any questions, contact <info@teamfemr.org>.
*/
package femr.license;

import femr.kit.KitId;
import org.junit.Before;
import org.junit.Test;

import java.security.KeyPair;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Self-contained JUnit tests for the licensing component. An in-test RSA key pair stands in for
 * fEMR Central's signing key, so no external keys, services, or AWS access are required.
 *
 * <p>Coverage: issue→verify round-trip, binding to a kit, all {@link LicenseStatus} outcomes, and
 * the critical failure modes (wrong key, tampered token, wrong-kit license).</p>
 */
public class LicenseServiceTest {

    private LicenseService service;
    private KeyPair centralKeys;      // fEMR Central's signing key pair
    private KitId kitId;
    private Instant now;

    @Before
    public void setUp() {
        service = new LicenseService();
        centralKeys = LicenseService.generateSigningKeyPair();
        kitId = KitId.generate();
        now = Instant.parse("2026-06-15T00:00:00Z");
    }

    private License licenseFor(KitId forKit, Instant notBefore, Instant expiresAt) {
        return new License(
                forKit.value(),
                "Acme Humanitarian Clinic",
                "STANDARD",
                now.minus(1, ChronoUnit.DAYS),
                notBefore,
                expiresAt);
    }

    @Test
    public void issueThenVerify_roundTripsClaims() {
        License original = licenseFor(kitId,
                now.minus(10, ChronoUnit.DAYS),
                now.plus(355, ChronoUnit.DAYS));
        String token = service.issue(original, centralKeys.getPrivate());

        License verified = service.verify(token, centralKeys.getPublic());
        assertEquals(kitId.value(), verified.getKitId());
        assertEquals("Acme Humanitarian Clinic", verified.getLicensee());
        assertEquals("STANDARD", verified.getTier());
        assertEquals(original.getExpiresAt(), verified.getExpiresAt());
    }

    @Test
    public void validate_validLicenseForThisKit() {
        String token = service.issue(
                licenseFor(kitId, now.minus(10, ChronoUnit.DAYS), now.plus(355, ChronoUnit.DAYS)),
                centralKeys.getPrivate());
        assertEquals(LicenseStatus.VALID,
                service.validate(token, kitId, centralKeys.getPublic(), now));
    }

    @Test
    public void validate_wrongKit() {
        KitId otherKit = KitId.generate();
        String token = service.issue(
                licenseFor(otherKit, now.minus(10, ChronoUnit.DAYS), now.plus(355, ChronoUnit.DAYS)),
                centralKeys.getPrivate());
        assertEquals(LicenseStatus.WRONG_KIT,
                service.validate(token, kitId, centralKeys.getPublic(), now));
    }

    @Test
    public void validate_expired() {
        String token = service.issue(
                licenseFor(kitId, now.minus(30, ChronoUnit.DAYS), now.minus(1, ChronoUnit.DAYS)),
                centralKeys.getPrivate());
        assertEquals(LicenseStatus.EXPIRED,
                service.validate(token, kitId, centralKeys.getPublic(), now));
    }

    @Test
    public void validate_notYetActive() {
        String token = service.issue(
                licenseFor(kitId, now.plus(5, ChronoUnit.DAYS), now.plus(100, ChronoUnit.DAYS)),
                centralKeys.getPrivate());
        assertEquals(LicenseStatus.NOT_YET_ACTIVE,
                service.validate(token, kitId, centralKeys.getPublic(), now));
    }

    @Test
    public void validate_signatureInvalid_whenVerifiedWithDifferentKey() {
        String token = service.issue(
                licenseFor(kitId, now.minus(10, ChronoUnit.DAYS), now.plus(355, ChronoUnit.DAYS)),
                centralKeys.getPrivate());
        KeyPair attacker = LicenseService.generateSigningKeyPair();
        assertEquals(LicenseStatus.SIGNATURE_INVALID,
                service.validate(token, kitId, attacker.getPublic(), now));
    }

    @Test
    public void validate_signatureInvalid_whenBodyTampered() {
        String token = service.issue(
                licenseFor(kitId, now.minus(10, ChronoUnit.DAYS), now.plus(355, ChronoUnit.DAYS)),
                centralKeys.getPrivate());
        // Flip the tier inside the signed body by rebuilding a token with a different body but the
        // original signature. Simplest tamper: mutate a character in the base64 body line.
        String tampered = tamperBodyLine(token);
        LicenseStatus status = service.validate(tampered, kitId, centralKeys.getPublic(), now);
        assertTrue("tampered token must not be VALID",
                status == LicenseStatus.SIGNATURE_INVALID || status == LicenseStatus.MALFORMED);
        assertFalse(status == LicenseStatus.VALID);
    }

    @Test
    public void validate_malformed_whenTokenIsGarbage() {
        assertEquals(LicenseStatus.MALFORMED,
                service.validate("this is not a license", kitId, centralKeys.getPublic(), now));
    }

    @Test
    public void validate_malformed_whenTokenBlank() {
        assertEquals(LicenseStatus.MALFORMED,
                service.validate("   ", kitId, centralKeys.getPublic(), now));
    }

    @Test
    public void verify_tamperedToken_failsClosed() {
        String token = service.issue(
                licenseFor(kitId, now.minus(10, ChronoUnit.DAYS), now.plus(355, ChronoUnit.DAYS)),
                centralKeys.getPrivate());
        String tampered = tamperBodyLine(token);
        try {
            service.verify(tampered, centralKeys.getPublic());
            fail("expected LicenseException for tampered token");
        } catch (LicenseException expected) {
            // ok — never returns unverified claims
        }
    }

    @Test
    public void license_rejectsExpiryBeforeStart() {
        try {
            new License("kit", "who", "STANDARD",
                    now, now.plus(10, ChronoUnit.DAYS), now.plus(1, ChronoUnit.DAYS));
            fail("expected LicenseException when expiresAt < notBefore");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void validate_isValidExactlyAtNotBeforeBoundary() {
        Instant start = now;
        String token = service.issue(
                licenseFor(kitId, start, now.plus(100, ChronoUnit.DAYS)),
                centralKeys.getPrivate());
        // Clock exactly at the activation instant must be VALID (inclusive boundary).
        assertEquals(LicenseStatus.VALID,
                service.validate(token, kitId, centralKeys.getPublic(), start));
    }

    @Test
    public void validate_isValidExactlyAtExpiryBoundary() {
        Instant end = now.plus(100, ChronoUnit.DAYS);
        String token = service.issue(
                licenseFor(kitId, now.minus(1, ChronoUnit.DAYS), end),
                centralKeys.getPrivate());
        // Clock exactly at the expiry instant must still be VALID; one second later is EXPIRED.
        assertEquals(LicenseStatus.VALID,
                service.validate(token, kitId, centralKeys.getPublic(), end));
        assertEquals(LicenseStatus.EXPIRED,
                service.validate(token, kitId, centralKeys.getPublic(), end.plusSeconds(1)));
    }

    @Test
    public void issue_rejectsNullArguments() {
        License lic = licenseFor(kitId, now, now.plus(1, ChronoUnit.DAYS));
        try {
            service.issue(null, centralKeys.getPrivate());
            fail("expected LicenseException for null license");
        } catch (LicenseException expected) {
            // ok
        }
        try {
            service.issue(lic, null);
            fail("expected LicenseException for null private key");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void verify_rejectsNullArguments() {
        try {
            service.verify(null, centralKeys.getPublic());
            fail("expected LicenseException for null token");
        } catch (LicenseException expected) {
            // ok
        }
        try {
            service.verify("x", null);
            fail("expected LicenseException for null public key");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void validate_rejectsNullKitOrKeyOrClock() {
        String token = service.issue(
                licenseFor(kitId, now, now.plus(1, ChronoUnit.DAYS)), centralKeys.getPrivate());
        try {
            service.validate(token, null, centralKeys.getPublic(), now);
            fail("expected LicenseException for null kitId");
        } catch (LicenseException expected) {
            // ok
        }
        try {
            service.validate(token, kitId, null, now);
            fail("expected LicenseException for null public key");
        } catch (LicenseException expected) {
            // ok
        }
        try {
            service.validate(token, kitId, centralKeys.getPublic(), null);
            fail("expected LicenseException for null clock");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void validate_nullToken_isMalformed() {
        assertEquals(LicenseStatus.MALFORMED,
                service.validate(null, kitId, centralKeys.getPublic(), now));
    }

    /** Mutate one character of the base64 {@code body=} line to simulate tampering. */
    private static String tamperBodyLine(String token) {
        String[] lines = token.split("\n");
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].startsWith("body=")) {
                char[] chars = lines[i].toCharArray();
                int pos = chars.length - 1;
                chars[pos] = (chars[pos] == 'A') ? 'B' : 'A';
                lines[i] = new String(chars);
            }
        }
        return String.join("\n", lines) + "\n";
    }
}
