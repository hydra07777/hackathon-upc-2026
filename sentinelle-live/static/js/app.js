/* Front du jalon 1 : bandeau /health, clients, compte et transactions. */
(function () {
  "use strict";

  var HEALTH_INTERVAL_MS = 3000;
  var currentAccountId = null;

  var TYPE_LABELS = {
    deposit: "Dépôt",
    withdrawal: "Retrait",
    transfer: "Virement",
  };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = text;
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function formatUsd(cents) {
    var sign = cents < 0 ? "-" : "";
    var abs = Math.abs(cents);
    var whole = Math.floor(abs / 100);
    var frac = String(abs % 100).padStart(2, "0");
    var grouped = String(whole).replace(/\B(?=(\d{3})+(?!\d))/g, " ");
    return sign + grouped + "," + frac + " USD";
  }

  function formatTimestamp(iso) {
    var date = new Date(iso);
    if (Number.isNaN(date.getTime())) {
      return iso;
    }
    return new Intl.DateTimeFormat("fr-FR", {
      dateStyle: "short",
      timeStyle: "short",
      timeZone: "UTC",
    }).format(date) + " UTC";
  }

  function statusLabel(status) {
    if (status === "active") return "Actif";
    if (status === "inactive") return "Inactif";
    if (status === "completed") return "Effectuée";
    return status;
  }

  function parseUsdToCents(raw) {
    var value = String(raw).trim().replace(",", ".");
    if (!/^\d+(\.\d{1,2})?$/.test(value)) {
      return null;
    }
    var parts = value.split(".");
    var whole = parts[0];
    var frac = parts[1] || "";
    var cents = Number(whole) * 100 + Number((frac + "00").slice(0, 2));
    if (!Number.isSafeInteger(cents) || cents <= 0) {
      return null;
    }
    return cents;
  }

  function setBanner(state, label) {
    var banner = document.getElementById("status-banner");
    if (!banner) {
      return;
    }
    banner.classList.remove("is-checking", "is-ok", "is-down");
    banner.classList.add(state);
    banner.textContent = label;
  }

  async function refreshHealth() {
    try {
      var response = await fetch("/health", {
        cache: "no-store",
        signal: AbortSignal.timeout(2500),
      });
      var body = await response.json();
      if (response.ok && body && body.status === "ok") {
        setBanner("is-ok", "Opérationnelle");
      } else {
        setBanner("is-down", "Indisponible");
      }
    } catch (error) {
      setBanner("is-down", "Indisponible");
    }
  }

  function startHealthMonitor() {
    var banner = document.getElementById("status-banner");
    if (!banner || banner.dataset.started === "1") {
      return;
    }
    banner.dataset.started = "1";
    refreshHealth();
    window.setInterval(refreshHealth, HEALTH_INTERVAL_MS);
  }

  async function requestJson(url, options) {
    options = options || {};
    var headers = Object.assign({}, options.headers || {});
    var token = window.sessionStorage.getItem("sentinelle_token");
    if (token) {
      headers["Authorization"] = "Bearer " + token;
    }
    options.headers = headers;
    var response = await fetch(url, options);
    var body = null;
    try {
      body = await response.json();
    } catch (error) {
      body = null;
    }
    if (!response.ok) {
      var message = body && body.error ? body.error : "La requête a échoué.";
      var err = new Error(message);
      err.code = body && body.code ? body.code : "";
      if (response.status === 401 && url !== "/api/auth/login") {
        window.sessionStorage.removeItem("sentinelle_token");
        window.sessionStorage.removeItem("sentinelle_role");
        window.location.assign("/login.html");
      }
      throw err;
    }
    return body;
  }

  function showMessage(node, kind, text) {
    if (!node) {
      return;
    }
    node.hidden = false;
    node.classList.remove("error", "ok");
    node.classList.add(kind);
    node.textContent = text;
  }

  function hideMessage(node) {
    if (!node) {
      return;
    }
    node.hidden = true;
    node.textContent = "";
  }

  function pageErrorNode() {
    return document.getElementById("page-error");
  }

  async function loadClientDetails() {
    var clients = await requestJson("/api/clients");
    return Promise.all(clients.map(function (client) {
      return requestJson("/api/clients/" + client.id);
    }));
  }

  async function loadDashboard() {
    var summary = document.getElementById("summary");
    hideMessage(pageErrorNode());
    var details = await loadClientDetails();
    var accountCount = 0;
    var totalCents = 0;
    details.forEach(function (client) {
      client.accounts.forEach(function (account) {
        accountCount += 1;
        totalCents += account.balance_cents;
      });
    });
    clear(summary);
    [
      ["Clients", String(details.length)],
      ["Comptes", String(accountCount)],
      ["Encours", formatUsd(totalCents)],
    ].forEach(function (item) {
      var card = el("article", "card");
      card.appendChild(el("span", "meta", item[0]));
      card.appendChild(el("strong", "stat", item[1]));
      summary.appendChild(card);
    });
  }

  async function loadClients() {
    var list = document.getElementById("client-list");
    hideMessage(pageErrorNode());
    var details = await loadClientDetails();
    clear(list);
    if (details.length === 0) {
      list.appendChild(el("p", null, "Aucun client."));
      return;
    }
    details.forEach(function (client) {
      var card = el("article", "client-card");
      card.appendChild(el("h2", null, client.first_name + " " + client.last_name));
      card.appendChild(el("p", "meta", client.phone));
      var accounts = el("ul", "account-list");
      client.accounts.forEach(function (account) {
        var item = el("li");
        var link = el(
          "a",
          "account-link",
          account.account_number + " · " + formatUsd(account.balance_cents) + " · " + statusLabel(account.status)
        );
        link.href = "/account.html?id=" + account.id;
        item.appendChild(link);
        accounts.appendChild(item);
      });
      card.appendChild(accounts);
      list.appendChild(card);
    });
  }

  function renderHistory(transactions) {
    var history = document.getElementById("history");
    clear(history);
    if (!transactions.length) {
      history.appendChild(el("p", null, "Aucune transaction."));
      return;
    }
    var table = el("table");
    var head = el("thead");
    var headRow = el("tr");
    ["Date", "Type", "Sens", "Contrepartie", "Montant", "Statut"].forEach(function (label) {
      headRow.appendChild(el("th", null, label));
    });
    head.appendChild(headRow);
    table.appendChild(head);
    var body = el("tbody");
    transactions.forEach(function (tx) {
      var row = el("tr");
      var counterparty = "—";
      if (tx.type === "transfer") {
        counterparty = tx.direction === "out"
          ? (tx.counterparty_account_number || "—")
          : (tx.account_number || "—");
      }
      var amount = el(
        "td",
        tx.direction === "out" ? "amount-out" : "amount-in",
        (tx.direction === "out" ? "− " : "+ ") + formatUsd(tx.amount_cents)
      );
      row.appendChild(el("td", null, formatTimestamp(tx.created_at)));
      row.appendChild(el("td", null, TYPE_LABELS[tx.type] || tx.type));
      row.appendChild(el("td", null, tx.direction === "out" ? "Sortie" : "Entrée"));
      row.appendChild(el("td", null, counterparty));
      row.appendChild(amount);
      row.appendChild(el("td", null, statusLabel(tx.status)));
      body.appendChild(row);
    });
    table.appendChild(body);
    history.appendChild(table);
  }

  async function fillTransferTargets() {
    var select = document.getElementById("tx-target");
    var details = await loadClientDetails();
    clear(select);
    details.forEach(function (client) {
      client.accounts.forEach(function (account) {
        if (account.id === currentAccountId || account.status !== "active") {
          return;
        }
        var option = el(
          "option",
          null,
          account.account_number + " — " + client.first_name + " " + client.last_name
        );
        option.value = String(account.id);
        select.appendChild(option);
      });
    });
  }

  function toggleTransferFields() {
    var type = document.getElementById("tx-type").value;
    document.getElementById("transfer-fields").hidden = type !== "transfer";
  }

  async function refreshAccount() {
    var account = await requestJson("/api/accounts/" + currentAccountId);
    var holder = await requestJson("/api/clients/" + account.client_id);
    var history = await requestJson("/api/accounts/" + currentAccountId + "/transactions");
    document.getElementById("account-title").textContent = "Compte " + account.account_number;
    document.getElementById("account-holder").textContent =
      holder.first_name + " " + holder.last_name + " · " + statusLabel(account.status) + " · " + account.currency;
    document.getElementById("account-balance").textContent = formatUsd(account.balance_cents);
    renderHistory(history);
    return account;
  }

  function setupAccountPage() {
    var form = document.getElementById("transaction-form");
    var params = new URLSearchParams(window.location.search);
    var idRaw = params.get("id");
    if (!idRaw || !/^[1-9]\d*$/.test(idRaw)) {
      showMessage(pageErrorNode(), "error", "Choisissez un compte depuis la liste des clients.");
      return;
    }
    currentAccountId = Number(idRaw);
    document.getElementById("tx-type").addEventListener("change", toggleTransferFields);
    toggleTransferFields();
    form.addEventListener("submit", onSubmitTransaction);
    refreshAccount()
      .then(function () {
        return fillTransferTargets();
      })
      .then(function () {
        form.hidden = false;
      })
      .catch(function (error) {
        showMessage(pageErrorNode(), "error", error.message);
      });
  }

  async function loadIdentity() {
    var token = window.sessionStorage.getItem("sentinelle_token");
    if (!token) {
      window.location.assign("/login.html");
      return;
    }
    var identity = await requestJson("/api/auth/me");
    window.sessionStorage.setItem("sentinelle_role", identity.role);
    var identityNode = document.getElementById("identity");
    if (identityNode) {
      identityNode.textContent = identity.username + " · " + identity.role;
    }
    var adminLink = document.getElementById("admin-link");
    if (adminLink) {
      adminLink.hidden = identity.role !== "admin";
    }
    var logoutButton = document.getElementById("logout-button");
    if (logoutButton) {
      logoutButton.hidden = false;
      logoutButton.addEventListener("click", logout);
    }
  }

  async function logout() {
    try {
      await requestJson("/api/auth/logout", { method: "POST" });
    } catch (error) {
      // L'effacement local reste valide même si la session a déjà expiré.
    }
    window.sessionStorage.removeItem("sentinelle_token");
    window.sessionStorage.removeItem("sentinelle_role");
    window.location.assign("/login.html");
  }

  async function setupLoginPage() {
    var form = document.getElementById("login-form");
    var message = document.getElementById("login-message");
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      hideMessage(message);
      var username = document.getElementById("username").value.trim();
      var password = document.getElementById("password").value;
      try {
        var result = await requestJson("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: username, password: password }),
        });
        window.sessionStorage.setItem("sentinelle_token", result.token);
        window.sessionStorage.setItem("sentinelle_role", result.role);
        window.location.assign(result.role === "admin" ? "/admin.html" : "/");
      } catch (error) {
        showMessage(message, "error", error.message);
      }
    });
  }

  async function refreshAdmin() {
    var users = await requestJson("/api/admin/users");
    var logs = await requestJson("/api/admin/login-logs?limit=100");
    var userBody = document.getElementById("admin-users");
    clear(userBody);
    users.forEach(function (user) {
      var row = el("tr");
      row.appendChild(el("td", null, user.username));
      row.appendChild(el("td", null, user.display_name));
      row.appendChild(el("td", null, user.role));
      row.appendChild(el("td", null, user.active === 1 ? "Actif" : "Inactif"));
      userBody.appendChild(row);
    });
    var logBody = document.getElementById("admin-logs");
    clear(logBody);
    logs.forEach(function (entry) {
      var row = el("tr");
      if (entry.success === 0) row.className = "failure";
      row.appendChild(el("td", null, formatTimestamp(entry.timestamp)));
      row.appendChild(el("td", null, entry.username || "—"));
      row.appendChild(el("td", null, entry.source_ip));
      row.appendChild(el("td", null, entry.success === 1 ? "Succès" : "Échec"));
      row.appendChild(el("td", null, entry.reason));
      logBody.appendChild(row);
    });
  }

  function setupAdminPage() {
    refreshAdmin()
      .then(function () {
        window.setInterval(refreshAdmin, 3000);
      })
      .catch(function (error) {
        showMessage(pageErrorNode(), "error", error.message);
      });
  }

  async function onSubmitTransaction(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var message = document.getElementById("form-message");
    var button = form.querySelector("button[type='submit']");
    hideMessage(message);
    var type = document.getElementById("tx-type").value;
    var cents = parseUsdToCents(document.getElementById("tx-amount").value);
    if (cents === null) {
      showMessage(message, "error", "Montant invalide. Indiquez un montant positif avec au plus deux décimales.");
      return;
    }
    var payload = {
      account_id: currentAccountId,
      type: type,
      amount_cents: cents,
    };
    if (type === "transfer") {
      var target = document.getElementById("tx-target").value;
      if (!target) {
        showMessage(message, "error", "Choisissez un compte destinataire.");
        return;
      }
      payload.to_account_id = Number(target);
    }
    button.disabled = true;
    try {
      await requestJson("/api/transactions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      document.getElementById("tx-amount").value = "";
      await refreshAccount();
      await fillTransferTargets();
      showMessage(message, "ok", "Transaction enregistrée. Le solde a été mis à jour.");
    } catch (error) {
      showMessage(message, "error", error.message);
    } finally {
      button.disabled = false;
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    startHealthMonitor();
    var page = document.body.dataset.page;
    if (page === "login") {
      setupLoginPage();
    } else if (page === "admin") {
      loadIdentity().then(setupAdminPage).catch(function (error) {
        showMessage(pageErrorNode(), "error", error.message);
      });
    } else if (page === "home") {
      loadIdentity().catch(function () {});
      loadDashboard().catch(function (error) {
        showMessage(pageErrorNode(), "error", error.message);
      });
    } else if (page === "clients") {
      loadIdentity().catch(function () {});
      loadClients().catch(function (error) {
        showMessage(pageErrorNode(), "error", error.message);
      });
    } else if (page === "account") {
      loadIdentity().catch(function () {});
      setupAccountPage();
    }
  });
})();
