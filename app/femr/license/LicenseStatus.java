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

/**
 * The outcome of validating a license against a kit at a point in time.
 *
 * <p>Separated from the cryptographic signature check: a license can be authentically signed by
 * fEMR Central yet still be unusable on this kit (wrong kit, expired, or not yet active). Only
 * {@link #VALID} means the kit may run under the license.</p>
 */
public enum LicenseStatus {

    /** Signature verified, bound to this kit, and within its active window. */
    VALID,

    /** The signature did not verify against the trusted public key (forged or tampered). */
    SIGNATURE_INVALID,

    /** Authentic, but bound to a different KitID than this kit. */
    WRONG_KIT,

    /** Authentic and for this kit, but the current time is past the expiry date. */
    EXPIRED,

    /** Authentic and for this kit, but the current time is before the activation date. */
    NOT_YET_ACTIVE,

    /** The license text could not be parsed into the expected claims. */
    MALFORMED
}
