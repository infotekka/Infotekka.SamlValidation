using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Infotekka.SamlValidation.Utilities
{
    public class XmlUtility
    {
        public static bool VerifyXmlSignature(byte[] XmlData, X509Certificate2? SigningCertificate = null) {
            bool isValid = false;
            var xrs = new XmlReaderSettings {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null
            };
            var xmlDoc = new XmlDocument() {
                PreserveWhitespace = true
            };
            using (var xd = new MemoryStream(XmlData)) {
                using (var xr = XmlReader.Create(xd, xrs)) {
                    xmlDoc.Load(xr);
                }
            }

            var sig = xmlDoc
                .ChildNodes
                .Cast<XmlNode>()
                .First(w => w is XmlElement)
                .ChildNodes
                .Cast<XmlNode>()
                .Where(w => w.LocalName == "Signature")
                .Cast<XmlElement>()
                .FirstOrDefault();

            if (sig != null) {
                var sXml = new SignedXml(xmlDoc);
                sXml.LoadXml(sig);

                if (SigningCertificate == null) {
                    isValid = sXml.CheckSignature();
                } else {
                    //var rsaKey = SigningCertificate.GetRSAPublicKey();
                    //isValid = sXml.CheckSignature(rsaKey);
                    isValid = sXml.CheckSignature(SigningCertificate, true);
                }
            }
            return isValid;
        }

        public static bool VerifyXmlSignatureByRef(byte[] XmlData, string RefId, X509Certificate2 SigningCertificate = null) {
            bool isValid = false;
            var xrs = new XmlReaderSettings {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null
            };
            var xmlDoc = new XmlDocument() {
                PreserveWhitespace = true
            };
            using (var xd = new MemoryStream(XmlData)) {
                using (var xr = XmlReader.Create(xd, xrs)) {
                    xmlDoc.Load(xr);
                }
            }
            var sig = xmlDoc
                .GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl)
                .Cast<XmlElement>()
                .FirstOrDefault(w => w!.SelectSingleNode("./*[local-name()='SignedInfo']/*[local-name()='Reference']")!.Attributes!["URI"]!.Value == $"#{RefId}");

            if (sig != null) {
                var sXml = new SignedXml(xmlDoc);
                sXml.LoadXml(sig);

                if (SigningCertificate == null) {
                    isValid = sXml.CheckSignature();
                } else {
                    isValid = sXml.CheckSignature(SigningCertificate, true);
                }
            }
            return isValid;
        }
    }
}
