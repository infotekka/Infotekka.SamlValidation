using Infotekka.SamlValidation.Utilities;
using System.Xml;

namespace Infotekka.SamlValidation.Components.Pages
{
    public partial class Home
    {
        string? XmlContent = "";

        bool? IsValidResponse;

        bool? IsValidAssertion;

        List<string> ValidationLog = new();

        void ResetForm() {
            XmlContent = null;
            ClearLog();
        }

        void ClearLog() {
            IsValidResponse = null;
            IsValidAssertion = null;
            ValidationLog.Clear();
        }

        void ValidateTextArea() {
            ClearLog();

            if (!String.IsNullOrWhiteSpace(XmlContent)) {
                byte[] xmlData;

                try {
                    xmlData = Convert.FromBase64String(XmlContent);
                    ValidationLog.Add("Input is Base64 encoded, decoded to XML.");
                } catch {
                    xmlData = System.Text.Encoding.UTF8.GetBytes(XmlContent);
                    ValidationLog.Add("Input is not Base64 encoded, using raw XML.");
                }

                using (var xr = XmlReader.Create(new MemoryStream(xmlData))) {
                    var xmlDoc = new XmlDocument() {
                        PreserveWhitespace = true
                    };
                    xmlDoc.Load(xr);

                    var responseId = xmlDoc?
                        .ChildNodes?
                        .Cast<XmlNode>()?
                        .First(w => w is XmlElement)?
                        .Attributes?["ID"]?
                        .Value;

                    ValidationLog.Add($"Found response node with ID: {responseId}");

                    ValidationLog.Add("Checking response signature...");

                    IsValidResponse = XmlUtility.VerifyXmlSignature(xmlData);
                    if (!IsValidResponse.Value) {
                        ValidationLog.Add("Standard XML signature verification failed, attempting to verify by reference ID...");
                        if (!String.IsNullOrWhiteSpace(responseId)) {
                            IsValidResponse = XmlUtility.VerifyXmlSignatureByRef(xmlData, responseId);
                        } else {
                            ValidationLog.Add("Unable to determine response ID.");
                        }
                    }
                    if (IsValidResponse.Value) {
                        ValidationLog.Add("Response signature is valid.");
                    } else {
                        ValidationLog.Add("Response signature is invalid.");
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
                            ValidationLog.Add("Standard XML signature verification failed, attempting to verify by reference ID...");
                            if (!String.IsNullOrWhiteSpace(assertionId)) {
                                IsValidAssertion = XmlUtility.VerifyXmlSignatureByRef(xmlData, assertionId);
                            } else {
                                ValidationLog.Add("Unable to determine assertion ID.");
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
