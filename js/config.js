/* config.js - settings the app owner can change without touching the code. */
window.APP_CONFIG = {
  appName: "RadSentinel",
  version: "2.0.0",
  brand: "#0B3C49",
  // Shared Microsoft Form used to evaluate all the AI agent apps; this app is pre-selected.
  // Add "RadSentinel" as a choice in the form's "Which app" question so the pre-selection works.
  msFormsUrl: "https://forms.cloud.microsoft/Pages/ResponsePage.aspx?id=avQQIp-I0UecSYeCHmv1UQ3bz4pAts1IrL2vItohW7FUM1FKN0JERjNON0lPSEpMWU5CSFVDSzY1VS4u&r2f3eb0c5080a474b989b28d08591d169=%22RadSentinel%22",
  feedbackEmail: "muthu.ramachandran@forti5.tech",
  disclaimer: "RadSentinel is a research prototype for teaching, evaluation and pilot planning. It checks written reports and AI results and can analyse a chest X-ray with an open research model in the browser (not validated for clinical use); it is not a medical device. A named radiologist makes every final decision. Its knowledge base summarises public guidance in plain language and is not clinical, legal, regulatory or security advice.",
};
