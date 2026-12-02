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

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;

/**
 * Issues and verifies fEMR license keys that are cryptographically bound to one kit.
 *
 * <p>This is a self-contained component in the same spirit as {@code femr.crypto}: it depends only
 * on the Java platform (JCE) and the sibling {@code femr.kit} / {@code femr.license} classes. It
 * touches no fEMR services, DI, configuration, or database. Where {@code EnvelopeCrypto} encrypts
 * (keeping data secret), this class <b>signs</b> (proving data is authentic) — a license is not a
 * secret, its whole job is to be unforgeable and tied to a specific kit.</p>
 *
 * <h3>Roles and keys</h3>
 * <ul>
 *   <li><b>fEMR Central</b> holds the RSA <em>private</em> key and is the only party that can
 *       {@link #issue(License, PrivateKey) issue} (sign) a license.</li>
 *   <li>A <b>kit</b> ships with only the matching RSA <em>public</em> key and uses it to
 *       {@link #validate(String, KitId, PublicKey, Instant) validate} the license file it is given.
 *       The kit cannot mint or alter a license.</li>
 * </ul>
 *
 * <h3>Signed token format</h3>
 * <p>A license key is the license body (see {@link License#canonicalBytes()}) plus a detached RSA
 * signature over exactly those bytes, rendered line-based and dependency-free:</p>
 * <pre>
 *   FEMRLICKEY1
 *   sigAlg=SHA256withRSA
 *   body=&lt;base64 of License.canonicalBytes()&gt;
 *   signature=&lt;base64 RSA signature over the raw canonical bytes&gt;
 * </pre>
 */
public final class LicenseService {

    /** Token wrapper magic/version; distinct from the inner {@link License#MAGIC_V1}. */
    static final String TOKEN_MAGIC_V1 = "FEMRLICKEY1";

    /** Signature algorithm identifier (recorded in the token so it is self-describing). */
    public static final String SIG_ALG_ID = "SHA256withRSA";

    private static final int RSA_KEY_BITS = 2048;

    /**
     * Sign a license with fEMR Central's private key, producing a portable license-key token.
     *
     * @param license the claims to protect; must not be null.
     * @param centralPrivateKey the RSA private key held by fEMR Central; must not be null.
     * @return the serialized, signed license-key token (UTF-8 text).
     * @throws LicenseException on any failure.
     */
    public String issue(License license, PrivateKey centralPrivateKey) {
        if (license == null) {
            throw new LicenseException("license must not be null");
        }
        if (centralPrivateKey == null) {
            throw new LicenseException("centralPrivateKey must not be null");
        }
        try {
            byte[] body = license.canonicalBytes();
            Signature signer = Signature.getInstance(SIG_ALG_ID);
            signer.initSign(centralPrivateKey);
            signer.update(body);
            byte[] signature = signer.sign();

            Base64.Encoder b64 = Base64.getEncoder();
            return TOKEN_MAGIC_V1 + "\n"
                    + "sigAlg=" + SIG_ALG_ID + "\n"
                    + "body=" + b64.encodeToString(body) + "\n"
                    + "signature=" + b64.encodeToString(signature) + "\n";
        } catch (GeneralSecurityException e) {
            throw new LicenseException("Could not sign license", e);
        }
    }

    /**
     * Verify a license-key token's signature against the trusted public key and, if authentic,
     * return the parsed claims.
     *
     * @throws LicenseException if the token is malformed or the signature does not verify (fails
     *                          closed — never returns unverified claims).
     */
    public License verify(String token, PublicKey centralPublicKey) {
        if (token == null) {
            throw new LicenseException("token must not be null");
        }
        if (centralPublicKey == null) {
            throw new LicenseException("centralPublicKey must not be null");
        }

        String[] lines = token.split("\n");
        if (lines.length < 4 || !TOKEN_MAGIC_V1.equals(lines[0].trim())) {
            throw new LicenseException("Unrecognized or unsupported license-key format");
        }

        String sigAlg = null;
        byte[] body = null;
        byte[] signature = null;
        Base64.Decoder b64 = Base64.getDecoder();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.trim().isEmpty()) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq < 0) {
                throw new LicenseException("Malformed license-key line: " + line);
            }
            String key = line.substring(0, eq);
            String value = line.substring(eq + 1).trim();
            switch (key) {
                case "sigAlg":
                    sigAlg = value;
                    break;
                case "body":
                    body = decodeBase64(value, "body");
                    break;
                case "signature":
                    signature = decodeBase64(value, "signature");
                    break;
                default:
                    break; // forward-compatible: ignore unknown fields
            }
        }
        if (sigAlg == null || body == null || signature == null) {
            throw new LicenseException("License-key token is missing one or more required fields");
        }
        if (!SIG_ALG_ID.equals(sigAlg)) {
            throw new LicenseException("Unsupported license signature algorithm: " + sigAlg);
        }

        try {
            Signature verifier = Signature.getInstance(SIG_ALG_ID);
            verifier.initVerify(centralPublicKey);
            verifier.update(body);
            if (!verifier.verify(signature)) {
                throw new LicenseException("License signature did not verify (forged or tampered)");
            }
        } catch (GeneralSecurityException e) {
            throw new LicenseException("License signature verification error", e);
        }

        // Signature is good; parsing the body cannot change what was signed.
        return License.fromCanonicalBytes(body);
    }

    /**
     * Full check of a license-key token for a given kit at a given time, returning a
     * {@link LicenseStatus} rather than throwing. This is what a kit calls at startup.
     *
     * <p>Order of checks: signature first (is it authentic?), then kit binding (is it <em>my</em>
     * license?), then the time window. Only {@link LicenseStatus#VALID} permits running.</p>
     *
     * @param token the license-key token text; may be null/blank (→ {@link LicenseStatus#MALFORMED}).
     * @param localKitId the kit's own authoritative KitID; must not be null.
     * @param centralPublicKey the trusted public key shipped with the kit; must not be null.
     * @param now the clock reading to evaluate the window against; must not be null.
     */
    public LicenseStatus validate(String token, KitId localKitId, PublicKey centralPublicKey, Instant now) {
        if (localKitId == null || centralPublicKey == null || now == null) {
            throw new LicenseException("localKitId, centralPublicKey, and now must not be null");
        }
        if (token == null || token.trim().isEmpty()) {
            return LicenseStatus.MALFORMED;
        }

        License license;
        try {
            license = verify(token, centralPublicKey);
        } catch (LicenseException e) {
            // Distinguish "couldn't even parse" from "parsed but signature bad" for clearer status.
            if (e.getMessage() != null && e.getMessage().contains("did not verify")) {
                return LicenseStatus.SIGNATURE_INVALID;
            }
            // Try a parse-only pass: if the body is structurally fine, the failure was the signature.
            return classifyVerifyFailure(token);
        }

        if (!license.getKitId().equals(localKitId.value())) {
            return LicenseStatus.WRONG_KIT;
        }
        if (now.isBefore(license.getNotBefore())) {
            return LicenseStatus.NOT_YET_ACTIVE;
        }
        if (now.isAfter(license.getExpiresAt())) {
            return LicenseStatus.EXPIRED;
        }
        return LicenseStatus.VALID;
    }

    /**
     * Generate an RSA-2048 signing key pair. In production fEMR Central owns the private key and
     * only the public key ships with a kit; this helper exists for callers and tests, mirroring
     * {@code EnvelopeCrypto.generateRecipientKeyPair()}.
     */
    public static KeyPair generateSigningKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(RSA_KEY_BITS, new SecureRandom());
            return kpg.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new LicenseException("Could not generate RSA signing key pair", e);
        }
    }

    private LicenseStatus classifyVerifyFailure(String token) {
        // The token wrapper was well-formed enough to reach verify() but something failed. If the
        // embedded body parses, the fault is the signature; otherwise the token is malformed.
        try {
            String[] lines = token.split("\n");
            for (String line : lines) {
                if (line.startsWith("body=")) {
                    byte[] body = Base64.getDecoder().decode(line.substring("body=".length()).trim());
                    License.fromCanonicalBytes(body); // throws if structurally bad
                    return LicenseStatus.SIGNATURE_INVALID;
                }
            }
        } catch (RuntimeException ignored) {
            // fall through
        }
        return LicenseStatus.MALFORMED;
    }

    private static byte[] decodeBase64(String value, String field) {
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new LicenseException("Field '" + field + "' is not valid Base64", e);
        }
    }
}
