/* interfaces.js - the integration contracts of RadSentinel v2.0 (design section 5, Table 5).
 *
 * v2.0 runs every service inside the browser. These definitions fix the inputs and outputs of each logical service so
 * a hospital-controlled service can replace the browser version later without redesign. Only the browser versions are
 * built; the hospital versions refuse with a plain message, because shared worklists, user accounts, central audit and
 * live PACS/RIS connections cannot be provided safely by a browser-only tool.
 *
 *   StudySource       where images come from        now: a local file          later: DICOMweb (WADO-RS) from PACS, study identity from RIS
 *   InferenceService  where the image AI runs       now: this browser (ONNX)    later: a hospital-controlled inference server
 *   ReportSink        where signed reports go       now: local download        later: HL7 v2 / FHIR delivery with acknowledgement
 *   Worklist          who reads which study         not available in v2.0       later: RIS worklist with priorities
 *   Identity          who is using the tool         role choice only (NOT a security control)   later: hospital single sign-on with role-based access
 *   AuditStore        where the audit trail lives   this tab (download to keep) later: central, append-only, backed up
 */
(function (global) {
  "use strict";
  const later = (what, phase) => () => { throw new Error(`${what} is designed but not built in v2.0 (planned for ${phase}). RadSentinel v2.0 is a browser-only research demonstrator.`); };

  /** @typedef {{ bytes: Uint8Array, name: string, kind: "png"|"jpeg"|"dicom" }} StudyFile */
  const StudySource = {
    local: { name: "Local file (this browser)", available: true, read: async (file) => ({ bytes: new Uint8Array(await file.arrayBuffer()), name: file.name, kind: /\.dcm$/i.test(file.name) ? "dicom" : /\.png$/i.test(file.name) ? "png" : "jpeg" }) },
    dicomweb: { name: "DICOMweb from PACS", available: false, read: later("Reading studies from PACS over DICOMweb", "Phase 2") },
  };
  /** @typedef {{ prob:number[], raw:number[], embed:Float32Array, fmap:Float32Array }} InferenceResult */
  const InferenceService = {
    browser: { name: "ONNX Runtime Web in this browser", available: true, run: (input) => global.RadImagingModel.infer(input) },
    hospital: { name: "Hospital-controlled inference server", available: false, run: later("A hospital inference server", "Phase 2") },
  };
  const ReportSink = {
    download: { name: "Save to this computer (PDF and FHIR-shaped JSON)", available: true },
    fhir: { name: "FHIR DiagnosticReport delivery with acknowledgement", available: false, send: later("Sending reports to the hospital record", "Phase 3") },
  };
  const Worklist = { available: false, next: later("A shared reporting worklist", "Phase 3") };
  const Identity = { available: false, note: "Choosing a role changes what the screen shows; it is not a security control.", signIn: later("Hospital sign-in with role-based access", "Phase 2") };
  const AuditStore = { browser: { name: "This tab (download to keep)", available: true }, central: { name: "Central append-only audit store", available: false, write: later("A central audit store", "Phase 2") } };

  const api = { StudySource, InferenceService, ReportSink, Worklist, Identity, AuditStore };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.RadInterfaces = api;
})(typeof window !== "undefined" ? window : globalThis);
