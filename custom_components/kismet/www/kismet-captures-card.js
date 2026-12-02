// Kismet captures card: lists the capture copies kept by the Kismet WIDS integration and
// downloads them. Shipped and loaded by the integration (no resource setup needed).
//
//   type: custom:kismet-captures-card
//   title: Captures          # optional
//   limit: 10                # optional, newest captures shown
//   entity: sensor.<server>_last_capture   # optional, refresh when it changes
//
// Listing uses the admin-only websocket command `kismet/captures`. Each download asks
// Home Assistant to sign the file's URL for 60 s (`auth/sign_path`), so links only work
// for the logged-in user who clicked them. Delete asks for confirmation in the card, then
// calls `kismet/delete_capture`, which removes Kismet's snapshot and HA's copy.

const KISMET_RESULT = {
  deleted: "",
  missing: "Kismet's copy was already gone.",
  unsupported: "Kismet's copy wasn't deleted: this Kismet has no delete route.",
  no_admin_key: "Kismet's copy wasn't deleted: no admin key is set.",
  error: "Kismet's copy wasn't deleted",
};

const fmtSize = (n) =>
  n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} kB`;

class KismetCapturesCard extends HTMLElement {
  setConfig(config) {
    this._config = { title: "Captures", limit: 10, ...config };
    this._captures = null;
    this._error = null;
    this._notice = null;
    this._confirming = null;
    this._busy = null;
    if (!this.shadowRoot) this.attachShadow({ mode: "open" });
    this._render();
  }

  set hass(hass) {
    const first = !this._hass;
    this._hass = hass;
    const entity = this._config && this._config.entity;
    const state = entity && hass.states[entity] ? hass.states[entity].state : null;
    if (first || state !== this._lastState) {
      this._lastState = state;
      this._load();
    }
  }

  connectedCallback() {
    this._timer = setInterval(() => this._load(), 60000);
  }

  disconnectedCallback() {
    clearInterval(this._timer);
  }

  getCardSize() {
    return 4;
  }

  getGridOptions() {
    return { columns: 12, min_rows: 3 };
  }

  static getStubConfig() {
    return { limit: 10 };
  }

  async _load() {
    if (!this._hass) return;
    try {
      const result = await this._hass.callWS({ type: "kismet/captures" });
      this._captures = result.captures.slice(0, this._config.limit);
      this._error = null;
    } catch (err) {
      this._error = err && err.message ? err.message : String(err && err.code ? err.code : err);
    }
    this._render();
  }

  async _download(file, label) {
    try {
      const signed = await this._hass.callWS({ type: "auth/sign_path", path: file.url, expires: 60 });
      const link = document.createElement("a");
      link.href = signed.path;
      link.download = `${label}-${file.name}`;
      link.rel = "noopener";
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (err) {
      this._error = `Download failed: ${err && err.message ? err.message : err}`;
      this._render();
    }
  }

  async _delete(label) {
    this._busy = label;
    this._render();
    try {
      const result = await this._hass.callWS({ type: "kismet/delete_capture", label });
      let text = KISMET_RESULT[result.kismet] ?? "";
      if (result.kismet === "error" && result.detail) text += `: ${result.detail}`;
      this._notice = `Deleted ${label}.${text ? " " + text : ""}`;
      this._error = null;
    } catch (err) {
      this._error = `Delete failed: ${err && err.message ? err.message : err}`;
    }
    this._busy = null;
    this._confirming = null;
    await this._load();
  }

  _render() {
    if (!this.shadowRoot || !this._config) return;
    const root = this.shadowRoot;
    root.innerHTML = "";
    const style = document.createElement("style");
    style.textContent = `
      ha-card { padding: 12px 16px 8px; }
      h2 { margin: 0 0 8px; font-size: var(--ha-card-header-font-size, 20px); font-weight: 400; }
      .capture { padding: 6px 0; border-top: 1px solid var(--divider-color); }
      .capture:first-of-type { border-top: none; }
      .when { color: var(--secondary-text-color); font-size: 12px; }
      .label { font-family: var(--code-font-family, monospace); font-size: 13px; word-break: break-all; }
      .file { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-top: 4px; }
      .file span { font-family: var(--code-font-family, monospace); font-size: 13px; }
      button { cursor: pointer; border: 1px solid var(--primary-color); color: var(--primary-color);
               background: none; border-radius: 6px; padding: 2px 10px; font: inherit; font-size: 13px; }
      button.danger { border-color: var(--error-color); color: var(--error-color); }
      button.danger.solid { background: var(--error-color); color: var(--text-primary-color, #fff); }
      button:disabled { opacity: 0.5; cursor: default; }
      .head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
      .confirm { margin-top: 6px; padding: 8px; border: 1px solid var(--error-color); border-radius: 6px; }
      .confirm .actions { display: flex; gap: 8px; justify-content: flex-end; margin-top: 6px; }
      .notice { color: var(--secondary-text-color); padding: 4px 0 8px; }
      .empty, .error { color: var(--secondary-text-color); padding: 4px 0 8px; }
      .error { color: var(--error-color); }
    `;
    root.appendChild(style);
    const card = document.createElement("ha-card");
    const title = document.createElement("h2");
    title.textContent = this._config.title;
    card.appendChild(title);

    if (this._error) {
      const err = document.createElement("div");
      err.className = "error";
      err.textContent = this._error.includes("unauthorized")
        ? "Only admin users can see captures."
        : this._error;
      card.appendChild(err);
    }
    if (this._notice) {
      const notice = document.createElement("div");
      notice.className = "notice";
      notice.textContent = this._notice;
      card.appendChild(notice);
    }
    if (this._captures && !this._captures.length) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "No captures yet.";
      card.appendChild(empty);
    }
    for (const capture of this._captures || []) {
      const row = document.createElement("div");
      row.className = "capture";
      const when = document.createElement("div");
      when.className = "when";
      when.textContent = new Date(capture.time).toLocaleString();
      const label = document.createElement("div");
      label.className = "label";
      label.textContent = capture.label;
      const head = document.createElement("div");
      head.className = "head";
      const del = document.createElement("button");
      del.className = "danger";
      del.textContent = this._busy === capture.label ? "Deleting…" : "Delete";
      del.disabled = Boolean(this._busy) || this._confirming === capture.label;
      del.addEventListener("click", () => {
        this._confirming = capture.label;
        this._notice = null;
        this._render();
      });
      head.append(label, del);
      row.append(when, head);
      if (this._confirming === capture.label && this._busy !== capture.label) {
        const box = document.createElement("div");
        box.className = "confirm";
        const text = document.createElement("div");
        text.textContent =
          "Delete this capture? This removes Kismet's copy on the server and HA's copy. It can't be undone.";
        const actions = document.createElement("div");
        actions.className = "actions";
        const cancel = document.createElement("button");
        cancel.textContent = "Cancel";
        cancel.addEventListener("click", () => {
          this._confirming = null;
          this._render();
        });
        const yes = document.createElement("button");
        yes.className = "danger solid";
        yes.textContent = "Delete";
        yes.addEventListener("click", () => this._delete(capture.label));
        actions.append(cancel, yes);
        box.append(text, actions);
        row.appendChild(box);
      }
      if (!capture.files.length) {
        const none = document.createElement("div");
        none.className = "empty";
        none.textContent = "No traffic copied for this capture.";
        row.appendChild(none);
      }
      for (const file of capture.files) {
        const line = document.createElement("div");
        line.className = "file";
        const name = document.createElement("span");
        name.textContent = `${file.name} · ${fmtSize(file.size)}`;
        const button = document.createElement("button");
        button.textContent = "Download";
        button.addEventListener("click", () => this._download(file, capture.label));
        line.append(name, button);
        row.appendChild(line);
      }
      card.appendChild(row);
    }
    root.appendChild(card);
  }
}

if (!customElements.get("kismet-captures-card")) {
  customElements.define("kismet-captures-card", KismetCapturesCard);
  window.customCards = window.customCards || [];
  window.customCards.push({
    type: "kismet-captures-card",
    name: "Kismet captures",
    description: "Download the packet captures copied by the Kismet WIDS integration.",
  });
}
