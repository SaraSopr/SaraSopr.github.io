// Mounts the assistant ("Ask about a call") and adds Compass's own checks on top of the
// runtime's consent card. Based on the agentify-website skill's templates/site.js.
// Compass has only read actions, so it has no confirmation dialogs of its own.
import { App } from "./js/app.js";

/**
 * Boots the browser runtime in the "Ask about a call" panel.
 */
export class AssistantMount {
  static GREETING = "Ask about a call, or ask a lab directly. I answer from the published text, with its source. When the answer is not here, I ask the lab's own agent, after you agree, and it may ask the labs it trusts.";

  /**
   * Hosts the assistant may contact: nodes Compass reached and did not block in the
   * visitor's latest search, and that its manifest allows. Worked out by code.
   */
  static trustedHosts() {
    const nodes = App.page?.result?.nodes || [];
    const allowed = new Set((AssistantMount.manifest?.allowed_peers || []).map((o) => new URL(o).host));
    return new Set(nodes.filter((n) => n.state === "live").map((n) => new URL(n.origin).host).filter((h) => allowed.has(h)));
  }

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.manifest = booted.engine.top?.manifest || null;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;
      const needsKey = !booted.engine.mockLLM && !booted.engine.publisherFundedLLM
        && (!booted.engine.byokKey || booted.engine.byokKey === "demo");
      AssistantMount.needsKey = needsKey;
      status.textContent = needsKey
        ? "The assistant needs your AI provider key: open Model and key."
        : "Assistant ready.";
      if (!needsKey) AssistantMount.greet();
      document.querySelector("#ask-form").addEventListener("submit", AssistantMount.ask);
      document.querySelector("#ask-btn").disabled = false;
      return booted.engine;
    } catch (error) {
      status.textContent = "The assistant could not load. Search and results still work.";
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) first.textContent = AssistantMount.GREETING;
  }

  /**
   * Send the visitor's question about the selected call through the runtime's chat.
   */
  static ask(event) {
    event.preventDefault();
    const note = document.querySelector("#ask-note");
    const id = document.querySelector("#ask-call").value;
    const question = document.querySelector("#ask-question").value.trim();
    if (!question) {
      note.textContent = "Type a question first.";
      document.querySelector("#ask-question").focus();
      return;
    }
    if (AssistantMount.needsKey && !AssistantMount.engine.byokKey) {
      note.textContent = "The question is ready. First connect an AI provider in the panel that just opened (Connect with Otari, or paste your own key and select Save and start), then select Ask.";
      note.classList.add("ask-note-warn");
      document.querySelector("#model-key-btn")?.click();
      return;
    }
    note.textContent = "";
    note.classList.remove("ask-note-warn");
    App.page.selectCall(id || null);
    const input = document.querySelector("#ns-input");
    const send = document.querySelector("#ns-send");
    if (!input || !send || input.disabled) {
      note.textContent = "The assistant is busy. Wait for its answer, then ask again.";
      return;
    }
    input.value = id ? `About ${id}: ${question}` : question;
    const router = AssistantMount.engine.userRouter?.baseUrl || AssistantMount.manifest?.llm_router?.base_url || "";
    let host = "your AI provider";
    try { host = new URL(router).host; } catch { /* keep the generic name */ }
    App.page.addReceipt({
      kind: "llm", to: host, to_label: "your AI provider", via: null, consent: "sent",
      request: id ? `${input.value} — plus the public data of ${id} when the assistant reads it.` : input.value,
      result: "Your profile is not part of it: the assistant cannot read it.",
    });
    send.click();
    document.querySelector("#ask-question").value = "";
  }

  static async review(items) {
    const confirmed = await AssistantMount.defaultReview(items);
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  /**
   * Before the assistant (or a node it asks) contacts any origin: decline by code what
   * Compass does not trust or what looks like personal data, otherwise show the runtime's
   * card. Every decision goes into the receipt. "Always allow" counts as one allow, so each
   * later call is shown and logged too.
   */
  static async consent(info) {
    const text = String(info.requestText || "");
    const host = String(info.peerOrigin || "");
    let auto = null;
    if (!AssistantMount.trustedHosts().has(host)) {
      auto = "Compass did not reach this node in your search, or blocked it.";
    } else if (/[^\s@]+@[^\s@]+\.[a-z]{2,}/i.test(text) || /\+?\d[\d\s().-]{7,}\d/.test(text)) {
      auto = "The request looked like it contained personal data.";
    }
    const row = {
      kind: "assistant", to: host, to_label: String(info.peerLabel || host).slice(0, 80), via: "Assistant",
      request: text.slice(0, 400), consent: auto ? "auto-declined" : null, result: auto,
    };
    App.page.addReceipt(row);
    if (auto) return "decline";
    const answer = AssistantMount.defaultConsent(info);
    AssistantMount.focusConsentCard();
    const decision = await answer;
    row.consent = decision === "decline" ? "declined" : "allowed";
    App.page.renderReceipt();
    AssistantMount.keepFocusInChat();
    return decision === "always" ? "allow" : decision;
  }

  static focusConsentCard() {
    const cards = document.querySelectorAll("#ns-msgs .ns-consent");
    const card = cards[cards.length - 1];
    const title = card ? card.querySelector(".ns-consent-title") : null;
    if (!title) return;
    card.setAttribute("role", "group");
    card.setAttribute("aria-label", title.textContent);
    const active = document.activeElement;
    if (active && active !== document.body && !active.closest("#agent-app") && !active.closest("#ask-form")) return;
    title.tabIndex = -1;
    title.focus();
  }

  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ask-question")?.focus();
    }
  }
}

if (typeof window !== "undefined") {
  await AssistantMount.start();
}
