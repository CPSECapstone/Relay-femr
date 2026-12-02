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

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Tests for the {@link License} claim record and its canonical serialization.
 *
 * <p>The canonical form is what the database phase will persist and reload, so the round-trip,
 * forward-compatibility, and fail-closed parsing behavior are covered here deliberately.</p>
 */
public class LicenseTest {

    private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");

    private License sample() {
        return new License(
                "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
                "Acme Humanitarian Clinic",
                "STANDARD",
                T0,
                T0.plus(1, ChronoUnit.DAYS),
                T0.plus(365, ChronoUnit.DAYS));
    }

    @Test
    public void canonicalBytes_roundTrips() {
        License original = sample();
        License parsed = License.fromCanonicalBytes(original.canonicalBytes());
        assertEquals(original.getKitId(), parsed.getKitId());
        assertEquals(original.getLicensee(), parsed.getLicensee());
        assertEquals(original.getTier(), parsed.getTier());
        assertEquals(original.getIssuedAt(), parsed.getIssuedAt());
        assertEquals(original.getNotBefore(), parsed.getNotBefore());
        assertEquals(original.getExpiresAt(), parsed.getExpiresAt());
    }

    @Test
    public void canonicalBytes_isDeterministic() {
        // Same claims must produce byte-identical output (so a signature made elsewhere verifies).
        assertArrayEquals(sample().canonicalBytes(), sample().canonicalBytes());
    }

    @Test
    public void fromCanonicalBytes_ignoresUnknownFieldsForwardCompat() {
        String withExtra = new String(sample().canonicalBytes(), StandardCharsets.UTF_8)
                + "futureField=somevalue\n";
        License parsed = License.fromCanonicalBytes(withExtra.getBytes(StandardCharsets.UTF_8));
        assertEquals("STANDARD", parsed.getTier());
    }

    @Test
    public void fromCanonicalBytes_rejectsNull() {
        try {
            License.fromCanonicalBytes(null);
            fail("expected LicenseException for null");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void fromCanonicalBytes_rejectsGarbage() {
        try {
            License.fromCanonicalBytes("not a license".getBytes(StandardCharsets.UTF_8));
            fail("expected LicenseException for garbage");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void fromCanonicalBytes_rejectsMissingField() {
        // Drop the expiresAt line.
        String text = "FEMRLIC1\n"
                + "kitId=k\n"
                + "licensee=who\n"
                + "tier=STANDARD\n"
                + "issuedAt=0\n"
                + "notBefore=0\n";
        try {
            License.fromCanonicalBytes(text.getBytes(StandardCharsets.UTF_8));
            fail("expected LicenseException for missing required claim");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void fromCanonicalBytes_rejectsNonNumericEpoch() {
        String text = "FEMRLIC1\n"
                + "kitId=k\n"
                + "licensee=who\n"
                + "tier=STANDARD\n"
                + "issuedAt=notanumber\n"
                + "notBefore=0\n"
                + "expiresAt=10\n";
        try {
            License.fromCanonicalBytes(text.getBytes(StandardCharsets.UTF_8));
            fail("expected LicenseException for non-numeric epoch");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void constructor_rejectsBlankClaims() {
        try {
            new License("", "who", "STANDARD", T0, T0, T0.plus(1, ChronoUnit.DAYS));
            fail("expected LicenseException for blank kitId");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void constructor_rejectsDelimiterCharsInClaims() {
        // '=' or newline in a claim would corrupt the line-based canonical form.
        try {
            new License("kit", "who=hacker", "STANDARD", T0, T0, T0.plus(1, ChronoUnit.DAYS));
            fail("expected LicenseException for '=' in a claim");
        } catch (LicenseException expected) {
            // ok
        }
        try {
            new License("kit", "who\ntier=ENTERPRISE", "STANDARD", T0, T0, T0.plus(1, ChronoUnit.DAYS));
            fail("expected LicenseException for newline in a claim");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void constructor_rejectsNullInstants() {
        try {
            new License("kit", "who", "STANDARD", null, T0, T0.plus(1, ChronoUnit.DAYS));
            fail("expected LicenseException for null instant");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void constructor_rejectsExpiryBeforeStart() {
        try {
            new License("kit", "who", "STANDARD", T0,
                    T0.plus(10, ChronoUnit.DAYS), T0.plus(1, ChronoUnit.DAYS));
            fail("expected LicenseException when expiresAt < notBefore");
        } catch (LicenseException expected) {
            // ok
        }
    }

    @Test
    public void isWithinWindow_boundariesInclusive() {
        License lic = sample(); // window: [T0+1d, T0+365d]
        Instant start = lic.getNotBefore();
        Instant end = lic.getExpiresAt();
        assertTrue("start boundary should be inside", lic.isWithinWindow(start));
        assertTrue("end boundary should be inside", lic.isWithinWindow(end));
        assertFalse("one second before start is outside",
                lic.isWithinWindow(start.minusSeconds(1)));
        assertFalse("one second after end is outside",
                lic.isWithinWindow(end.plusSeconds(1)));
        assertTrue("mid-window is inside",
                lic.isWithinWindow(start.plus(100, ChronoUnit.DAYS)));
    }
}
