using Infotekka.SamlValidation.Utilities;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Infotekka.SamlValidation.Components.Pages
{
    public partial class Home
    {
        string? XmlContent = "";

        bool? IsValidResponse;

        bool? IsValidAssertion;

        bool showXml;

        string? rawXml;

        string? issuer;

        X509Certificate2? responseCert = null;

        X509Certificate2 assertionCert = null;

        List<string> ValidationLog = new();

        void ResetForm() {
            XmlContent = null;
            ClearLog();
        }

        void ClearLog() {
            IsValidResponse = null;
            IsValidAssertion = null;
            showXml = false;
            issuer = null;
            responseCert = null;
            ValidationLog.Clear();
        }

        void ValidateTextArea() {
            ClearLog();

            if (!String.IsNullOrWhiteSpace(XmlContent)) {
                byte[] xmlData;

                try {
                    xmlData = Convert.FromBase64String(XmlContent);
                    ValidationLog.Add("Input is Base64 encoded, decoded to XML.");
                    showXml = true;
                } catch {
                    xmlData = System.Text.Encoding.UTF8.GetBytes(XmlContent);
                    ValidationLog.Add("Input is not Base64 encoded, using raw XML.");
                    showXml = false;
                }
                rawXml = System.Text.Encoding.UTF8.GetString(xmlData);

                using (var xr = XmlReader.Create(new MemoryStream(xmlData))) {
                    var xmlDoc = new XmlDocument() {
                        PreserveWhitespace = true
                    };
                    xmlDoc.Load(xr);

                    //Get display values
                    issuer = xmlDoc?
                        .ChildNodes?
                        .Cast<XmlNode>()?
                        .First(w => w is XmlElement)?
                        .ChildNodes?
                        .Cast<XmlNode>()?
                        .FirstOrDefault(w => w.LocalName == "Issuer")?
                        .InnerText;

                    var responseId = xmlDoc?
                        .ChildNodes?
                        .Cast<XmlNode>()?
                        .First(w => w is XmlElement)?
                        .Attributes?["ID"]?
                        .Value;

                    ValidationLog.Add($"Found response node with ID: {responseId}");

                    ValidationLog.Add("Attempting to extract response signature certificate...");

                    var responseCertText = xmlDoc!
                        .SelectSingleNode("./*[local-name()='Response']/*[local-name()='Signature']/*[local-name()='KeyInfo']/*[local-name()='X509Data']/*[local-name()='X509Certificate']")?
                        .InnerText;

                    if (String.IsNullOrWhiteSpace(responseCertText)) {
                        ValidationLog.Add("No response signature certificate found.");
                    } else {
                        ValidationLog.Add("Response signature certificate found.");
                        responseCert = X509CertificateLoader.LoadCertificate(System.Text.Encoding.UTF8.GetBytes(responseCertText));
                    }

                    ValidationLog.Add("Checking response signature...");

                    IsValidResponse = XmlUtility.VerifyXmlSignature(xmlData);
                    if (!IsValidResponse.Value) {
                        if (responseCert != null) {
                            ValidationLog.Add("XML response signature verification using embedded certificate failed. Attempting to use extracted certificate...");
                            IsValidResponse = XmlUtility.VerifyXmlSignature(xmlData, responseCert);
                        }
                        if (!IsValidResponse.Value) {
                            ValidationLog.Add("Standard XML response signature verification failed, attempting to verify by reference ID...");
                            if (!String.IsNullOrWhiteSpace(responseId)) {
                                IsValidResponse = XmlUtility.VerifyXmlSignatureByRef(xmlData, responseId);
                            } else {
                                ValidationLog.Add("Unable to determine response ID.");
                            }
                        }
                    }
                    if (IsValidResponse.Value) {
                        ValidationLog.Add("Response signature is valid.");
                    } else {
                        ValidationLog.Add("Response signature is invalid.");
                    }

                    var assertionCertText = xmlDoc!
                        .SelectSingleNode("./*[local-name()='Response']/*[local-name()='Assertion']/*[local-name()='Signature']/*[local-name()='KeyInfo']/*[local-name()='X509Data']/*[local-name()='X509Certificate']")?
                        .InnerText;

                    if (String.IsNullOrWhiteSpace(assertionCertText)) {
                        ValidationLog.Add("No assertion signature certificate found.");
                    } else {
                        ValidationLog.Add("Assertion signature certificate found.");
                        assertionCert = X509CertificateLoader.LoadCertificate(System.Text.Encoding.UTF8.GetBytes(assertionCertText));
                    }

                    ValidationLog.Add("Checking assertion signature...");

                    var assertionNode = xmlDoc?
                        .GetElementsByTagName("Response", xmlDoc!.DocumentElement!.NamespaceURI)
                        .Cast<XmlElement>()
                        .First()
                        .ChildNodes
                        .Cast<XmlNode>()
                        .FirstOrDefault(w => w.LocalName == "Assertion")
                        as XmlElement;

                    if (assertionNode != null) {
                        var assertionId = assertionNode.Attributes["ID"]?.Value;
                        ValidationLog.Add($"Found assertion node with ID: {assertionId}");
                        var assertionXml = assertionNode.OuterXml;
                        var assertionBytes = System.Text.Encoding.UTF8.GetBytes(assertionXml);

                        IsValidAssertion = XmlUtility.VerifyXmlSignature(assertionBytes);
                        if (!IsValidAssertion.Value) {
                            if (assertionCert != null) {
                                ValidationLog.Add("XML assertion signature verification using embedded certificate failed. Attempting to use extracted certificate...");
                                IsValidResponse = XmlUtility.VerifyXmlSignature(xmlData, assertionCert);
                            }
                            if (!IsValidAssertion.Value) {
                                ValidationLog.Add("Standard XML signature verification failed on assertion, attempting to verify by reference ID...");
                                if (!String.IsNullOrWhiteSpace(assertionId)) {
                                    IsValidAssertion = XmlUtility.VerifyXmlSignatureByRef(xmlData, assertionId);
                                } else {
                                    ValidationLog.Add("Unable to determine assertion ID.");
                                }
                            }
                        }
                        if (IsValidAssertion.Value) {
                            ValidationLog.Add("Assertion signature is valid.");
                        } else {
                            ValidationLog.Add("Assertion signature is invalid.");
                        }
                    } else {
                        ValidationLog.Add("No assertion node found.");
                        IsValidAssertion = null;
                    }
                }
            } else {
                ValidationLog.Add("No response XML to load.");
            }
        }
    }
}
