package io.github.volkansari.signmate

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import tr.gov.tubitak.uekae.esya.api.common.crypto.Algorithms
import tr.gov.tubitak.uekae.esya.api.common.util.LicenseUtil
import tr.gov.tubitak.uekae.esya.api.smartcard.android.acs.reader.ACSTerminalHandler
import tr.gov.tubitak.uekae.esya.api.smartcard.android.ccid.reader.SCDTerminalHandler
import tr.gov.tubitak.uekae.esya.api.smartcard.android.reader.atlantis.AtlantisReader
import tr.gov.tubitak.uekae.esya.api.smartcard.android.reader.atlantis.AtlantisTerminalHandler
import tr.gov.tubitak.uekae.esya.api.smartcard.apdu.APDUSmartCard
import java.math.BigInteger
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale

/** USB'deki AKİS kartına MA3 API ile bağlanır. Tüm çağrılar aynı iş parçacığından yapılır. */
class AkisCard private constructor(private val card: APDUSmartCard) {
    private val certs: Map<String, X509Certificate> = card.signatureCertificates.associate {
        val c = CertificateFactory.getInstance("X.509").generateCertificate(it.inputStream()) as X509Certificate
        hex(MessageDigest.getInstance("SHA-256").digest(c.encoded)) to c
    }

    fun describe(): List<Map<String, Any>> = certs.map { (id, c) -> mapOf("der" to c.encoded, "info" to info(id, c)) }

    /** Yanlış PIN'de LoginException atar. Kendiliğinden yeniden denenmez: kart kilitlenebilir. */
    fun login(pin: String) = card.login(pin)

    /** `hash`: sha256, sha384, sha512. Sertifikayla doğrulanmayan imza döndürülmez. */
    fun sign(certId: String, hash: String, message: ByteArray): ByteArray {
        val cert = certs.getValue(certId)
        val rsa = cert.publicKey.algorithm == "RSA"
        val alg = when (hash) {
            "sha256" -> if (rsa) Algorithms.SIGNATURE_RSA_SHA256 else Algorithms.SIGNATURE_ECDSA_SHA256
            "sha384" -> if (rsa) Algorithms.SIGNATURE_RSA_SHA384 else Algorithms.SIGNATURE_ECDSA_SHA384
            "sha512" -> if (rsa) Algorithms.SIGNATURE_RSA_SHA512 else Algorithms.SIGNATURE_ECDSA_SHA512
            else -> throw IllegalArgumentException(hash)
        }
        val sig = card.getSigner(cert, alg).sign(message)
        // MA3 ECDSA'yı DER ya da ham `r || s` döndürebilir; ikisi de kabul edilir.
        val forms = if (rsa) listOf(sig) else listOf(sig, ecdsaDer(sig))
        return forms.firstOrNull { s ->
            runCatching {
                Signature.getInstance(hash.uppercase(Locale.ROOT) + if (rsa) "withRSA" else "withECDSA").run {
                    initVerify(cert.publicKey)
                    update(message)
                    verify(s)
                }
            }.getOrDefault(false)
        } ?: throw IllegalStateException("karttan gelen imza sertifikayla doğrulanamadı")
    }

    fun close() {
        runCatching { card.logout() }
        runCatching { card.closeSession() }
    }

    companion object {
        fun findReader(c: Context): UsbDevice? =
            c.getSystemService(UsbManager::class.java).deviceList.values.firstOrNull { d ->
                (0 until d.interfaceCount).any { d.getInterface(it).interfaceClass == UsbConstants.USB_CLASS_CSCID } ||
                    AtlantisReader.isSupported(d)
            }

        /** USB izni önceden alınmış olmalıdır. */
        fun open(activity: Activity, device: UsbDevice, permission: PendingIntent): AkisCard {
            activity.assets.open("lisans.xml").use { LicenseUtil.setLicenseXml(it) }
            val maker = device.manufacturerName.orEmpty().uppercase(Locale.ROOT)
            val handler = when {
                AtlantisReader.isSupported(device) -> AtlantisTerminalHandler(activity, permission)
                device.vendorId == 0x072f || "ACS" in maker -> ACSTerminalHandler(activity, permission)
                else -> SCDTerminalHandler(activity, permission) // genel CCID
            }
            val card = APDUSmartCard(handler)
            card.setDisableSecureMessaging(true) // TÜBİTAK'ın Android örneğindeki ayar
            val terminal = card.terminalList.firstOrNull() ?: throw IllegalStateException("kart okuyucu açılamadı")
            card.openSession(terminal)
            return try {
                AkisCard(card)
            } catch (e: Throwable) {
                runCatching { card.closeSession() }
                throw e
            }
        }

        private fun hex(b: ByteArray, sep: String = "") = b.joinToString(sep) { "%02x".format(it) }

        private fun ecdsaDer(raw: ByteArray): ByteArray {
            fun tlv(tag: Int, b: ByteArray): ByteArray {
                val len = if (b.size < 128) byteArrayOf(b.size.toByte()) else byteArrayOf(0x81.toByte(), b.size.toByte())
                return byteArrayOf(tag.toByte()) + len + b
            }
            fun int(b: ByteArray) = tlv(2, BigInteger(1, b).toByteArray())
            val n = raw.size / 2
            return tlv(0x30, int(raw.copyOfRange(0, n)) + int(raw.copyOfRange(n, raw.size)))
        }

        private fun cn(dn: String) = Regex("(?:^|,)CN=((?:\\\\.|[^,\\\\])*)").find(dn)
            ?.groupValues?.get(1)?.replace(Regex("\\\\(.)"), "$1") ?: dn

        /** qcStatements içinde ETSI QcCompliance ya da BTK nitelikli sertifika beyanı. */
        private fun qualified(c: X509Certificate): Boolean {
            val v = hex(c.getExtensionValue("1.3.6.1.5.5.7.1.3") ?: return false)
            return "060604008e460101" in v || "060b608618013d0001a74e0101" in v
        }

        private fun info(id: String, c: X509Certificate): Map<String, Any> = mapOf(
            "id" to id,
            "subject" to cn(c.subjectX500Principal.name),
            "issuer" to cn(c.issuerX500Principal.name),
            "serial" to hex(c.serialNumber.toByteArray(), ":"),
            "notBefore" to c.notBefore.time / 1000,
            "notAfter" to c.notAfter.time / 1000,
            "expired" to runCatching { c.checkValidity() }.isFailure,
            "qualified" to qualified(c),
            "keyAlgorithm" to if (c.publicKey.algorithm == "RSA") "RSA" else "EC",
            "token" to "AKİS",
        )
    }
}
