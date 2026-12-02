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

import java.nio.charset.StandardCharsets;
import java.time.Instant;

/**
 * The set of claims that make up one fEMR license, independent of any signature.
 *
 * <p>A license answers: <em>which kit</em> may run, <em>who</em> it belongs to, <em>what tier</em>
 * they bought, and <em>for how long</em>. It is public, non-secret data — its value comes from
 * being <b>authentic</b> (signed by fEMR Central) and <b>bound to one kit</b>, not from being
 * hidden. The signature lives in the surrounding token (see {@link LicenseService}); this class is
 * just the signed-over content.</p>
 *
 * <h3>Canonical form</h3>
 * <p>{@link #canonicalBytes()} renders the claims to a fixed, line-based text form (the same
 * dependency-free Base64/line style as {@code femr.crypto.EncryptedEnvelope}). Signing and
 * verification operate on exactly these bytes, so the order and formatting below are part of the
 * contract and must not change without a version bump.</p>
 *
 * <pre>
 *   FEMRLIC1
 *   kitId=&lt;uuid&gt;
 *   licensee=&lt;name&gt;
 *   tier=&lt;TRIAL|STANDARD|ENTERPRISE&gt;
 *   issuedAt=&lt;epoch-seconds&gt;
 *   notBefore=&lt;epoch-seconds&gt;
 *   expiresAt=&lt;epoch-seconds&gt;
 * </pre>
 */
public final class License {

    /** Magic/version marker; first line of the canonical form. */
    static final String MAGIC_V1 = "FEMRLIC1";

    /** Current license schema version. */
    public static final int VERSION = 1;

    private final String kitId;
    private final String licensee;
    private final String tier;
    private final Instant issuedAt;
    private final Instant notBefore;
    private final Instant expiresAt;

    public License(String kitId,
                   String licensee,
                   String tier,
                   Instant issuedAt,
                   Instant notBefore,
                   Instant expiresAt) {
        this.kitId = require(kitId, "kitId");
        this.licensee = require(licensee, "licensee");
        this.tier = require(tier, "tier");
        if (issuedAt == null || notBefore == null || expiresAt == null) {
            throw new LicenseException("issuedAt, notBefore, and expiresAt must not be null");
        }
        if (expiresAt.isBefore(notBefore)) {
            throw new LicenseException("expiresAt must not be before notBefore");
        }
        this.issuedAt = issuedAt;
        this.notBefore = notBefore;
        this.expiresAt = expiresAt;
    }

    public String getKitId() {
        return kitId;
    }

    public String getLicensee() {
        return licensee;
    }

    public String getTier() {
        return tier;
    }

    public Instant getIssuedAt() {
        return issuedAt;
    }

    public Instant getNotBefore() {
        return notBefore;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    /** True if {@code at} falls within [notBefore, expiresAt] inclusive. */
    public boolean isWithinWindow(Instant at) {
        return !at.isBefore(notBefore) && !at.isAfter(expiresAt);
    }

    /**
     * The exact bytes that are signed and verified. Deterministic: the same claims always produce
     * identical bytes, on any platform, so a signature made by Central verifies on a kit.
     */
    public byte[] canonicalBytes() {
        String text = MAGIC_V1 + "\n"
                + "kitId=" + kitId + "\n"
                + "licensee=" + licensee + "\n"
                + "tier=" + tier + "\n"
                + "issuedAt=" + issuedAt.getEpochSecond() + "\n"
                + "notBefore=" + notBefore.getEpochSecond() + "\n"
                + "expiresAt=" + expiresAt.getEpochSecond() + "\n";
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Parse claims previously produced by {@link #canonicalBytes()}.
     *
     * @throws LicenseException if the data is not a recognized license body (fails closed).
     */
    public static License fromCanonicalBytes(byte[] data) {
        if (data == null) {
            throw new LicenseException("Cannot parse null license body");
        }
        String[] lines = new String(data, StandardCharsets.UTF_8).split("\n");
        if (lines.length < 7 || !MAGIC_V1.equals(lines[0].trim())) {
            throw new LicenseException("Unrecognized or unsupported license format");
        }
        String kitId = null;
        String licensee = null;
        String tier = null;
        Long issuedAt = null;
        Long notBefore = null;
        Long expiresAt = null;
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.trim().isEmpty()) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq < 0) {
                throw new LicenseException("Malformed license line: " + line);
            }
            String key = line.substring(0, eq);
            String value = line.substring(eq + 1).trim();
            switch (key) {
                case "kitId":
                    kitId = value;
                    break;
                case "licensee":
                    licensee = value;
                    break;
                case "tier":
                    tier = value;
                    break;
                case "issuedAt":
                    issuedAt = parseEpoch(value, "issuedAt");
                    break;
                case "notBefore":
                    notBefore = parseEpoch(value, "notBefore");
                    break;
                case "expiresAt":
                    expiresAt = parseEpoch(value, "expiresAt");
                    break;
                default:
                    // Unknown field: ignore for forward compatibility (same rule as the envelope).
                    break;
            }
        }
        if (kitId == null || licensee == null || tier == null
                || issuedAt == null || notBefore == null || expiresAt == null) {
            throw new LicenseException("License is missing one or more required claims");
        }
        return new License(kitId, licensee, tier,
                Instant.ofEpochSecond(issuedAt),
                Instant.ofEpochSecond(notBefore),
                Instant.ofEpochSecond(expiresAt));
    }

    private static long parseEpoch(String value, String field) {
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException e) {
            throw new LicenseException("Claim '" + field + "' is not an epoch-seconds integer: " + value, e);
        }
    }

    private static String require(String value, String field) {
        if (value == null || value.trim().isEmpty()) {
            throw new LicenseException(field + " must not be null or blank");
        }
        if (value.indexOf('\n') >= 0 || value.indexOf('=') >= 0) {
            // These characters would corrupt the line-based canonical form.
            throw new LicenseException(field + " must not contain '=' or newline characters");
        }
        return value.trim();
    }
}
