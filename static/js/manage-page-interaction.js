(function initManagePageInteraction(root, factory) {
    const api = factory(typeof module === "object" && module.exports ? require("./section-navigation.js") : root.SectionNavigation);
    if (typeof module === "object" && module.exports) module.exports = api;
    if (root) root.ManagePageInteraction = api;
}(typeof globalThis !== "undefined" ? globalThis : this, function managePageInteractionFactory(navigation) {
    "use strict";

    const pageSizes = new Set([10, 20, 25, 50, 100]);
    const streamNames = ["inventory", "globalKey", "audit", "policyContext", "hostKey"];
    const authentication = Object.freeze({
        password: "password",
        perServerKey: "per-server-key",
        globalKey: "global-key",
        missing: "missing",
        unknown: "unknown",
        perServerKeyAndPassword: "per-server-key-and-password",
        globalKeyAndPassword: "global-key-and-password"
    });
    const creationAuthenticationMethods = new Set([
        authentication.password,
        authentication.perServerKey,
        authentication.globalKey
    ]);
    const ambiguousAuthentication = new Set([
        authentication.perServerKeyAndPassword,
        authentication.globalKeyAndPassword
    ]);
    const sectionDefinitions = [
        { id: "global-key", label: "Global SSH Credential", collapsed: true },
        { id: "add-server", label: "Add Server", collapsed: true },
        { id: "import", label: "Import inventory", collapsed: true },
        { id: "directory", label: "Server directory", collapsed: false },
        { id: "audit", label: "Audit trail", collapsed: true }
    ];

    function clone(value) {
        if (Array.isArray(value)) return value.map(clone);
        if (!value || typeof value !== "object") return value;
        return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, clone(item)]));
    }

    function normalizePort(value, fallback = 22) {
        const parsed = Number.parseInt(value, 10);
        return Number.isFinite(parsed) && parsed > 0 && parsed <= 65535 ? parsed : fallback;
    }

    function normalizeTags(value) {
        const seen = new Set();
        const items = Array.isArray(value) ? value : String(value || "").split(",");
        return items.map(item => String(item || "").trim()).filter(Boolean).filter(item => {
            const key = item.toLowerCase();
            if (seen.has(key)) return false;
            seen.add(key);
            return true;
        });
    }

    function normalizeServer(server) {
        if (!server || typeof server !== "object" || !String(server.name || "").trim()) return null;
        return { ...clone(server), name: String(server.name).trim(), tags: normalizeTags(server.tags), port: normalizePort(server.port, 22) };
    }

    function emptyStream() {
        return { nextRequestID: 1, inFlight: null, queued: null, lastError: "", data: null };
    }

    function defaultFilters() {
        return { search: "", tag: "", auth: "", group: "", pageSize: 20 };
    }

    function emptyPolicyContext() {
        return { policies: [], overrides: {}, originalOverrides: {}, outcome: { status: "idle", failures: [] } };
    }

    function createStore() {
        let inventory = [];
        let globalKeyAvailable = false;
        let creationAuthenticationMethod = authentication.password;
        let filters = defaultFilters();
        let sort = { key: "name", direction: "asc" };
        let page = 1;
        let workspace = {
            navigation: navigation.create("directory"),
            collapsed: Object.fromEntries(sectionDefinitions.map(section => [section.id, section.collapsed]))
        };
        let editor = { sessionID: 0, open: false, originalName: "", originalDraft: null, draft: null, hostKey: null, policyContext: emptyPolicyContext() };
        let audit = { query: { targetName: "", actor: "", category: "", action: "", status: "", failureCause: "", from: "", to: "", page: 1, pageSize: 20 }, items: [], total: 0, selectedID: "" };
        let inventoryImport = { generation: 0, phase: "file", fileName: "", format: "", fileValid: false, preview: null, selected: [], created: [], error: "", busy: false };
        let inventoryBulk = { generation: 0, selected: [], addTags: "", removeTags: "", availability: "", phase: "draft", preview: null, busy: false, message: "" };
        const inFlightCommands = new Set();
        const inFlightCommandScopes = new Set();
        const streams = Object.fromEntries(streamNames.map(name => [name, emptyStream()]));

        function effect(type, props) { return { type, ...props }; }
        function invalidateStream(stream) {
            const state = streams[stream];
            if (!state) return;
            state.inFlight = null;
            state.queued = null;
            state.lastError = "";
            state.data = null;
        }
        function invalidateEditorStreams() {
            invalidateStream("hostKey");
            invalidateStream("policyContext");
        }
        function request(stream, payload = {}) {
            const state = streams[stream];
            if (state.inFlight !== null) { state.queued = clone(payload); return []; }
            const requestID = state.nextRequestID++;
            state.inFlight = requestID;
            state.lastError = "";
            return [effect("fetchSnapshot", { stream, requestID, ...clone(payload) })];
        }
        function received(stream, requestID, data) {
            const state = streams[stream];
            if (!state || (requestID && state.inFlight !== requestID)) return [];
            state.inFlight = null;
            state.data = clone(data);
            const effects = [effect("render", { area: stream })];
            if (state.queued) { const queued = state.queued; state.queued = null; effects.push(...request(stream, queued)); }
            return effects;
        }
        function failed(stream, requestID, error) {
            const state = streams[stream];
            if (!state || (requestID && state.inFlight !== requestID)) return [];
            state.inFlight = null;
            state.lastError = String(error || "Failed to refresh.");
            const effects = [effect("render", { area: stream }), effect("announce", { scope: stream, message: state.lastError, error: true })];
            if (state.queued) { const queued = state.queued; state.queued = null; effects.push(...request(stream, queued)); }
            return effects;
        }
        function effectiveAuth(server) {
            if (server.has_key) {
                return server.has_password ? authentication.perServerKeyAndPassword : authentication.perServerKey;
            }
            if (streams.globalKey.data === null) {
                return authentication.unknown;
            }
            if (globalKeyAvailable) {
                return server.has_password ? authentication.globalKeyAndPassword : authentication.globalKey;
            }
            return server.has_password ? authentication.password : authentication.missing;
        }
        function effectiveAuthAfterCredentialClear(server, credential) {
            return effectiveAuth({
                ...server,
                has_key: credential === "key" ? false : !!server.has_key,
                has_password: credential === "password" ? false : !!server.has_password
            });
        }
        function projectedServer(server) {
            const auth = effectiveAuth(server);
            return { ...clone(server), effectiveAuth: auth, authenticationAmbiguous: ambiguousAuthentication.has(auth), availability: {
                label: server.disabled ? "Disabled" : "Enabled",
                actionLabel: server.disabled ? "Enable" : "Disable",
                description: server.disabled ? "Maintenance is paused. Configuration and history are retained." : "Disable to pause manual maintenance, scheduled runs, and automatic refreshes.",
                busy: inFlightCommandScopes.has(`server:${server.name}`)
            } };
        }
        function inventorySummary() {
            const summary = {
                total: inventory.length,
                password: 0,
                serverKey: 0,
                globalKey: 0,
                ambiguous: 0,
                missing: 0,
                unknown: 0,
                trustedHostKeys: 0,
                hostKeyAttention: 0,
                needsAttention: 0
            };
            inventory.forEach(server => {
                const auth = effectiveAuth(server);
                if (auth === authentication.password) summary.password++;
                if (auth === authentication.perServerKey) summary.serverKey++;
                if (auth === authentication.globalKey) summary.globalKey++;
                if (ambiguousAuthentication.has(auth)) summary.ambiguous++;
                if (auth === authentication.missing) summary.missing++;
                if (auth === authentication.unknown) summary.unknown++;
                if (server.host_key_status === "trusted") summary.trustedHostKeys++;
                else summary.hostKeyAttention++;
                if (auth === authentication.missing || auth === authentication.unknown || ambiguousAuthentication.has(auth) || server.host_key_status !== "trusted") summary.needsAttention++;
            });
            return summary;
        }
        function projectedInventory() {
            const search = filters.search.trim().toLowerCase();
            const tag = filters.tag.trim().toLowerCase();
            const filtered = inventory.filter(server => {
                const effectiveKey = !!server.has_key || globalKeyAvailable;
                if (filters.auth === "password" && !server.has_password) return false;
                if (filters.auth === "key" && !effectiveKey) return false;
                if (tag && !server.tags.some(value => value.toLowerCase().includes(tag))) return false;
                return !search || [server.name, server.host, server.user, server.tags.join(" ")].join(" ").toLowerCase().includes(search);
            }).sort((left, right) => {
                const value = server => (sort.key === "tags" ? server.tags.join(",") : server[sort.key] || "").toString().toLowerCase();
                return value(left).localeCompare(value(right)) * (sort.direction === "asc" ? 1 : -1);
            });
            const totalPages = Math.max(1, Math.ceil(filtered.length / filters.pageSize));
            const safePage = Math.min(Math.max(1, page), totalPages);
            const items = filtered.slice((safePage - 1) * filters.pageSize, safePage * filters.pageSize);
            const groups = new Map();
            if (!filters.group) groups.set("", items);
            items.forEach(server => {
                if (!filters.group) return;
                const auth = effectiveAuth(server);
                const keys = filters.group === "tag"
                    ? (server.tags.length ? server.tags : ["untagged"])
                    : [auth === authentication.unknown
                        ? "authentication unknown"
                        : ((server.has_key || globalKeyAvailable) ? (server.has_key ? "key" : "Global SSH Credential") : "no key") + " / " + (server.has_password ? "password" : "no password")];
                keys.forEach(key => { if (!groups.has(key)) groups.set(key, []); groups.get(key).push(server); });
            });
            return {
                allItems: inventory.map(projectedServer),
                filteredNames: filtered.map(server => server.name),
                items: items.map(projectedServer),
                groups: Array.from(groups.entries()).map(([key, value]) => ({ key, items: value.map(projectedServer) })),
                total: filtered.length,
                page: safePage,
                totalPages,
                activeFilterCount: ["search", "tag", "auth", "group"].filter(key => String(filters[key] || "").trim()).length,
                summary: inventorySummary()
            };
        }
        function parseDraftPort(value) {
            const raw = String(value ?? "").trim();
            if (raw === "") return { valid: true, value: 22, comparable: 22 };
            const valid = /^\d+$/.test(raw) && Number(raw) >= 1 && Number(raw) <= 65535;
            return {
                valid,
                value: valid ? Number(raw) : 22,
                comparable: valid ? Number(raw) : `invalid:${raw}`
            };
        }
        function serverDraftValidation(value = {}) {
            const missingFields = [
                !String(value.name || "").trim() && "name",
                !String(value.host || "").trim() && "host",
                !String(value.user || "").trim() && "user"
            ].filter(Boolean);
            if (missingFields.length) {
                return {
                    valid: false,
                    invalidFields: missingFields,
                    reason: `${missingFields.join(", ")} required.`
                };
            }

            const invalidFields = [];
            const reasons = [];
            if (!parseDraftPort(value.port).valid) {
                invalidFields.push("port");
                reasons.push("SSH port must be a whole number from 1 to 65535.");
            }
            const user = String(value.user || "").trim();
            if (user.length > 64 || !/^[A-Za-z0-9_.-]+$/.test(user)) {
                invalidFields.push("user");
                reasons.push("SSH username may contain only letters, digits, periods, hyphens, and underscores.");
            }
            return {
                valid: invalidFields.length === 0,
                invalidFields,
                reason: reasons.join(" ")
            };
        }
        function normalizedServerDraft(value = {}) {
            return {
                name: String(value.name || "").trim(),
                host: String(value.host || "").trim(),
                port: parseDraftPort(value.port).value,
                user: String(value.user || "").trim(),
                tags: normalizeTags(value.tags)
            };
        }
        function comparableServerDraft(value = {}) {
            return {
                name: String(value.name || "").trim(),
                host: String(value.host || "").trim(),
                port: parseDraftPort(value.port).comparable,
                user: String(value.user || "").trim(),
                tags: normalizeTags(value.tags)
            };
        }
        function policyMatchesDraft(policy) {
            const tags = normalizeTags(editor.draft?.tags).map(tag => tag.toLowerCase());
            const serverName = String(editor.draft?.name || editor.originalName || "").trim().toLowerCase();
            const targetTag = String(policy?.target_tag || "").trim().toLowerCase();
            const includeTags = Array.isArray(policy?.include_tags) ? policy.include_tags.map(tag => String(tag || "").trim().toLowerCase()).filter(Boolean) : [];
            const excludeTags = Array.isArray(policy?.exclude_tags) ? policy.exclude_tags.map(tag => String(tag || "").trim().toLowerCase()).filter(Boolean) : [];
            const targetServers = Array.isArray(policy?.target_servers) ? policy.target_servers.map(name => String(name || "").trim().toLowerCase()).filter(Boolean) : [];
            if (excludeTags.some(tag => tags.includes(tag))) return false;
            if (serverName && targetServers.includes(serverName)) return true;
            if (targetTag && tags.includes(targetTag)) return true;
            if (includeTags.some(tag => tags.includes(tag))) return true;
            const hasTargetFacts = !!targetTag || includeTags.length > 0 || targetServers.length > 0;
            return !hasTargetFacts && serverName && Array.isArray(policy?.matched_servers)
                ? policy.matched_servers.some(name => String(name || "").trim().toLowerCase() === serverName)
                : false;
        }
        function policyOverrideChanges() {
            return editor.policyContext.policies.flatMap(policy => {
                const policyID = String(policy?.id || "").trim();
                if (!policyID) return [];
                const matches = policyMatchesDraft(policy);
                const wasDisabled = !!editor.policyContext.originalOverrides[policyID];
                if (!matches && !wasDisabled) return [];
                return [{ policyID, disabled: matches ? !!editor.policyContext.overrides[policyID] : false }];
            });
        }
        function editorDirty() {
            if (!editor.open || !editor.originalDraft || !editor.draft) return false;
            if (editor.draft.passwordReplacement || editor.keyReplacement) return true;
            const original = comparableServerDraft(editor.originalDraft);
            const draft = comparableServerDraft(editor.draft);
            if (JSON.stringify(original) !== JSON.stringify(draft)) return true;
            return policyOverrideChanges().some(change => (
                !!editor.policyContext.originalOverrides[change.policyID] !== !!change.disabled
            ));
        }
        function projectedEditor() {
            const value = clone(editor);
            value.policyContext.visiblePolicies = value.policyContext.policies.filter(policyMatchesDraft);
            value.dirty = editorDirty();
            value.valid = serverDraftValidation(editor.draft || {}).valid;
            value.canSave = value.dirty && value.valid && !inFlightCommandScopes.has(`server:${editor.originalName}`);
            const acceptedServer = inventory.find(server => server.name === editor.originalName) || {};
            value.credentialOutcomes = {
                clearPassword: effectiveAuthAfterCredentialClear(acceptedServer, "password"),
                clearKey: effectiveAuthAfterCredentialClear(acceptedServer, "key")
            };
            return value;
        }
        function projectedCreation() {
            return {
                authenticationMethod: creationAuthenticationMethod,
                globalCredentialAvailable: globalKeyAvailable,
                passwordFieldVisible: creationAuthenticationMethod === authentication.password,
                keyFieldVisible: creationAuthenticationMethod === authentication.perServerKey
            };
        }
        function projectedAudit() {
            const value = clone(audit);
            value.selectedDetail = value.items.find(item => String(item.id) === value.selectedID) || null;
            return value;
        }
        function projectedWorkspace() {
            const summary = inventorySummary();
            return {
                activeSection: workspace.navigation.activeSection,
                areaSections: workspace.navigation.areaSections,
                sections: sectionDefinitions.map(section => {
                    let sectionSummary = "";
                    if (section.id === "global-key") {
                        const stream = streams.globalKey;
                        if (stream.lastError) sectionSummary = "Error";
                        else if (stream.inFlight !== null || stream.data === null) sectionSummary = "Checking…";
                        else sectionSummary = globalKeyAvailable ? "Configured" : "Not configured";
                    }
                    if (section.id === "add-server") sectionSummary = "Create an SSH target";
                    if (section.id === "import") sectionSummary = inventoryImport.phase === "result" ? `${inventoryImport.created.length} imported` : inventoryImport.preview ? `${inventoryImport.selected.length} selected · draft` : "CSV or JSON · disabled by default";
                    if (section.id === "directory") sectionSummary = `${summary.total} ${summary.total === 1 ? "server" : "servers"}`;
                    if (section.id === "audit") sectionSummary = `${audit.total} recent ${audit.total === 1 ? "event" : "events"}`;
                    return { id: section.id, label: section.label, collapsed: !!workspace.collapsed[section.id], summary: sectionSummary };
                })
            };
        }
        function commandPlan(command, payload = {}) {
            const target = String(payload.serverName || editor.originalName || "new").trim() || "new";
            const key = command === "auditPrune" || command.startsWith("globalKey") || command === "createServer" ? command : `${command}:${target}`;
            const scope = command === "auditPrune" ? "audit" : (command.startsWith("globalKey") ? "globalKey" : (command === "createServer" ? "server:create" : `server:${target}`));
            if (inFlightCommands.has(key) || inFlightCommandScopes.has(scope)) return { enabled: false, reason: "This Manage action is already in progress." };
            if (command === "createServer" || command === "saveEditor") {
                const rawDraft = command === "createServer" ? payload : editor.draft;
                const validation = serverDraftValidation(rawDraft);
                if (!validation.valid) return { enabled: false, reason: validation.reason, invalidFields: validation.invalidFields };
                const draft = normalizedServerDraft(rawDraft);
                if (command === "createServer") {
                    const authMethod = creationAuthenticationMethod;
                    if (authMethod === authentication.password && !payload.hasPassword) {
                        return { enabled: false, reason: "A password is required for password authentication.", invalidFields: ["pass"] };
                    }
                    if (authMethod === authentication.perServerKey && !payload.hasKeyFile) {
                        return { enabled: false, reason: "Choose a per-server SSH key.", invalidFields: ["key"] };
                    }
                    if (authMethod === authentication.globalKey && !globalKeyAvailable) {
                        return { enabled: false, reason: "No Global SSH Credential is configured.", invalidFields: ["auth"] };
                    }
                    return { enabled: true, key, scope, command, payload: { ...draft, authMethod, trustHostKey: !!payload.trustHostKey, uploadKey: authMethod === authentication.perServerKey && !!payload.hasKeyFile } };
                }
                if (!editorDirty()) return { enabled: false, reason: "The server draft is unchanged." };
                return { enabled: true, key, scope, command, payload: { ...draft, originalName: editor.originalName, sessionID: editor.sessionID, keyReplacement: !!editor.keyReplacement, policyOverrides: policyOverrideChanges() } };
            }
            if (command === "setServerDisabled") {
                const server = inventory.find(item => item.name === target);
                if (!server) return { enabled: false, reason: "Server is no longer in the inventory." };
                return { enabled: true, key, scope, command, payload: { serverName: target, disabled: !server.disabled } };
            }
            if (command === "trustHostKey") {
                const hostKey = editor.hostKey;
                if (!hostKey || !hostKey.fingerprint) return { enabled: false, reason: "Scan the current host key before trusting it." };
                return { enabled: true, key, scope, command, payload: { ...clone(hostKey), sessionID: editor.sessionID } };
            }
            return { enabled: true, key, scope, command, payload: clone(payload) };
        }
        function dispatch(event) {
            const input = event || {};
            switch (input.type) {
                case "bulkSelectionChanged": {
                    if (inventoryBulk.busy) return [];
                    const visible = new Set(projectedInventory().items.map(item => item.name));
                    if (!visible.has(input.name)) return [];
                    inventoryBulk.selected = inventoryBulk.selected.filter(name => name !== input.name);
                    if (input.selected && inventoryBulk.selected.length < 1000) inventoryBulk.selected.push(input.name);
                    inventoryBulk.generation++; inventoryBulk.phase = "draft"; inventoryBulk.preview = null; inventoryBulk.message = "";
                    return [effect("render", { area: "bulk" })];
                }
                case "bulkDraftChanged":
                    if (inventoryBulk.busy) return [];
                    inventoryBulk = { ...inventoryBulk, ...(input.patch || {}), generation: inventoryBulk.generation + 1, phase: "draft", preview: null, message: "" };
                    return [effect("render", { area: "bulk" })];
                case "bulkSelectionCleared":
                    if (inventoryBulk.busy) return [];
                    inventoryBulk.selected = []; inventoryBulk.generation++; inventoryBulk.phase = "draft"; inventoryBulk.preview = null;
                    return [effect("render", { area: "bulk" })];
                case "bulkPreviewRequested": {
                    if (inventoryBulk.busy || !inventoryBulk.selected.length) return [];
                    inventoryBulk.busy = true; inventoryBulk.message = "";
                    const draft = { names: clone(inventoryBulk.selected), add_tags: String(inventoryBulk.addTags).split(","), remove_tags: String(inventoryBulk.removeTags).split(",") };
                    if (inventoryBulk.availability) draft.disabled = inventoryBulk.availability === "disable";
                    return [effect("bulkRequest", { generation: inventoryBulk.generation, kind: "preview", body: draft })];
                }
                case "bulkPreviewReceived":
                    if (input.generation !== inventoryBulk.generation || !inventoryBulk.busy) return [];
                    inventoryBulk.busy = false; inventoryBulk.preview = clone(input.result); inventoryBulk.phase = "preview";
                    return [effect("focusBulk", { id: "bulk-preview-heading" })];
                case "bulkConfirmationRequested":
                    if (inventoryBulk.busy || inventoryBulk.phase !== "preview" || !inventoryBulk.preview?.can_confirm) return [];
                    inventoryBulk.phase = "confirmation";
                    return [effect("focusBulk", { id: "bulk-confirm-heading" })];
                case "bulkBackRequested":
                    if (!inventoryBulk.busy && inventoryBulk.phase === "confirmation") inventoryBulk.phase = "preview";
                    return [];
                case "bulkCommitRequested":
                    if (inventoryBulk.busy || inventoryBulk.phase !== "confirmation") return [];
                    inventoryBulk.busy = true; inventoryBulk.phase = "committing";
                    return [effect("bulkRequest", { generation: inventoryBulk.generation, kind: "commit", body: { batch_id: inventoryBulk.preview.batch_id } })];
                case "bulkCommitReceived":
                    if (input.generation !== inventoryBulk.generation || inventoryBulk.phase !== "committing") return [];
                    inventoryBulk.busy = false;
                    inventoryBulk.phase = input.result?.outcome === "success" ? "result" : "conflict";
                    inventoryBulk.message = input.result?.outcome === "success" ? `Updated ${inventoryBulk.selected.length} servers. Batch ${input.result.preview.batch_id}.` : String(input.result?.error || "No changes accepted. Request a new preview.");
                    inventoryBulk.preview = input.result?.preview || null;
                    if (input.result?.outcome === "success") inventoryBulk.selected = [];
                    return [effect("refresh", { streams: ["inventory", "audit"] }), effect("focusBulk", { id: "bulk-feedback" })];
                case "bulkRequestFailed":
                    if (input.generation !== inventoryBulk.generation || !inventoryBulk.busy) return [];
                    inventoryBulk.busy = false; inventoryBulk.phase = "draft"; inventoryBulk.preview = null;
                    inventoryBulk.message = input.uncertain ? "Result uncertain. Inventory is being refreshed. Check current values and audit, then request a new preview; do not repeat the previous confirmation." : String(input.error || "Preview failed. Request a new preview.");
                    return [effect("refresh", { streams: ["inventory", "audit"] }), effect("focusBulk", { id: "bulk-feedback" })];
                case "importFileSelected": {
                    if (inventoryImport.phase === "committing") return [];
                    const fileName = String(input.name || "");
                    const format = fileName.toLowerCase().endsWith(".csv") ? "csv" : fileName.toLowerCase().endsWith(".json") ? "json" : "";
                    inventoryImport = { generation: inventoryImport.generation + 1, phase: "file", fileName, format, fileValid: !!format && Number(input.size) <= 2 * 1024 * 1024, preview: null, selected: [], created: [], error: !format ? "Choose a .csv or .json file." : Number(input.size) > 2 * 1024 * 1024 ? "Inventory files must be at most 2 MiB." : "", busy: false };
                    return [effect("render", { area: "import" })];
                }
                case "importPreviewRequested": {
                    if (!inventoryImport.fileValid || inventoryImport.busy || inventoryImport.phase !== "file") return [];
                    inventoryImport.busy = true;
                    return [effect("render", { area: "import" }), effect("previewImport", { generation: inventoryImport.generation, format: inventoryImport.format })];
                }
                case "importPreviewReceived": {
                    if (input.generation !== inventoryImport.generation || !inventoryImport.busy || inventoryImport.phase === "committing") return [];
                    inventoryImport.preview = clone(input.preview);
                    inventoryImport.selected = (input.preview?.rows || []).filter(row => !row.errors?.length).map(row => row.row);
                    inventoryImport.phase = "preview";
                    inventoryImport.error = "";
                    inventoryImport.busy = false;
                    return [effect("render", { area: "import" }), effect("focusImport", { id: "import-preview-heading" })];
                }
                case "importRowSelectionChanged": {
                    if (inventoryImport.phase !== "preview" || inventoryImport.busy) return [];
                    const row = inventoryImport.preview?.rows.find(row => row.row === Number(input.row));
                    if (!row || row.errors?.length) return [];
                    inventoryImport.selected = inventoryImport.selected.filter(id => id !== row.row);
                    if (input.selected) inventoryImport.selected.push(row.row);
                    return [effect("render", { area: "import" })];
                }
                case "importConfirmationRequested":
                    if (inventoryImport.phase !== "preview" || !inventoryImport.selected.length || inventoryImport.busy) return [];
                    inventoryImport.phase = "confirmation";
                    inventoryImport.error = "";
                    return [effect("render", { area: "import" }), effect("focusImport", { id: "import-confirm-heading" })];
                case "importSelectionRequested":
                    if (inventoryImport.phase !== "confirmation") return [];
                    inventoryImport.phase = "preview";
                    return [effect("render", { area: "import" }), effect("focusImport", { id: "import-preview-heading" })];
                case "importCommitRequested": {
                    if (inventoryImport.phase !== "confirmation" || inventoryImport.busy || !inventoryImport.selected.length) return [];
                    inventoryImport.phase = "committing";
                    inventoryImport.busy = true;
                    const rows = inventoryImport.preview.rows.filter(row => inventoryImport.selected.includes(row.row)).map(({ row, name, host, port, user, tags }) => ({ row, name, host, port, user, tags }));
                    return [effect("render", { area: "import" }), effect("commitImport", { generation: inventoryImport.generation, selection: { batch_id: inventoryImport.preview.batch_id, rows } })];
                }
                case "importCommitReceived": {
                    if (input.generation !== inventoryImport.generation || inventoryImport.phase !== "committing") return [];
                    inventoryImport.busy = false;
                    if (input.result?.outcome === "success") {
                        inventoryImport.phase = "result";
                        inventoryImport.created = clone(input.result.created || []);
                        inventoryImport.preview = null;
                        inventoryImport.selected = [];
                        return [effect("render", { area: "import" }), effect("focusImport", { id: "import-result-heading" }), effect("refresh", { streams: ["inventory", "audit"] })];
                    }
                    if (input.result?.preview) {
                        inventoryImport.preview = clone(input.result.preview);
                        inventoryImport.selected = inventoryImport.preview.rows.filter(row => !row.errors?.length).map(row => row.row);
                    }
                    inventoryImport.phase = "preview";
                    inventoryImport.error = String(input.result?.error || "Import failed. Review the preview and retry.");
                    return [effect("render", { area: "import" }), effect("focusImport", { id: "import-preview-heading" })];
                }
                case "importRequestFailed":
                    if (input.generation !== inventoryImport.generation || !inventoryImport.busy) return [];
                    inventoryImport.busy = false;
                    inventoryImport.phase = inventoryImport.preview ? "preview" : "file";
                    inventoryImport.error = String(input.error || "Import request failed. Retry shortly.");
                    return [effect("render", { area: "import" }), effect("focusImport", { id: "import-feedback" })];
                case "importReset":
                    if (inventoryImport.phase === "committing") return [];
                    inventoryImport = { generation: inventoryImport.generation + 1, phase: "file", fileName: "", format: "", fileValid: false, preview: null, selected: [], created: [], error: "", busy: false };
                    return [effect("render", { area: "import" }), effect("focusImport", { id: "inventory-import-file" })];
                case "inventorySnapshotReceived":
                    if (input.requestID && streams.inventory.inFlight !== input.requestID) return [];
                    inventory = (Array.isArray(input.items) ? input.items : []).map(normalizeServer).filter(Boolean);
                    return received("inventory", input.requestID, { items: inventory });
                case "globalKeySnapshotReceived": if (input.requestID && streams.globalKey.inFlight !== input.requestID) return []; globalKeyAvailable = !!input.hasKey; if (!globalKeyAvailable && creationAuthenticationMethod === authentication.globalKey) creationAuthenticationMethod = authentication.password; return received("globalKey", input.requestID, { hasKey: globalKeyAvailable });
                case "creationAuthenticationChanged": { const method = String(input.authenticationMethod || ""); if (creationAuthenticationMethods.has(method) && (method !== authentication.globalKey || globalKeyAvailable)) creationAuthenticationMethod = method; return [effect("render", { area: "creation" })]; }
                case "filtersChanged": if (!inventoryBulk.busy) { inventoryBulk.selected = []; inventoryBulk.preview = null; inventoryBulk.phase = "draft"; inventoryBulk.generation++; } filters = { ...filters, ...(input.patch || {}) }; filters.pageSize = pageSizes.has(Number(filters.pageSize)) ? Number(filters.pageSize) : 20; page = 1; return [effect("render", { area: "inventory" })];
                case "filtersReset": if (!inventoryBulk.busy) { inventoryBulk.selected = []; inventoryBulk.preview = null; inventoryBulk.phase = "draft"; inventoryBulk.generation++; } filters = defaultFilters(); page = 1; return [effect("render", { area: "inventory" })];
                case "sortChanged": sort = sort.key === input.key ? { key: input.key, direction: sort.direction === "asc" ? "desc" : "asc" } : { key: input.key || "name", direction: "asc" }; return [effect("render", { area: "inventory" })];
                case "pageChanged": page = Math.max(1, Number(input.page) || 1); return [effect("render", { area: "inventory" })];
                case "sectionScrollIntent":
                    workspace.navigation = { ...workspace.navigation, explicitSection: "" };
                    return [];
                case "sectionInteracted":
                    if (workspace.collapsed[input.sectionID] === undefined) return [];
                    workspace.navigation = navigation.select(workspace.navigation, input.sectionID);
                    return [effect("render", { area: "workspace" })];
                case "sectionGeometryReceived": {
                    const next = navigation.reconcile(workspace.navigation, { ...input.geometry, sections: (input.geometry.sections || []).filter(section => workspace.collapsed[section.id] !== undefined) });
                    if (JSON.stringify(next) === JSON.stringify(workspace.navigation)) return [];
                    workspace.navigation = next;
                    return [effect("render", { area: "workspace" })];
                }
                case "sectionCollapseToggled": {
                    if (workspace.collapsed[input.sectionID] === undefined) return [];
                    workspace.collapsed[input.sectionID] = !workspace.collapsed[input.sectionID];
                    return [effect("render", { area: "workspace" }),
                        ...(workspace.collapsed[input.sectionID] ? [effect("clearSectionLocation", { sectionID: input.sectionID })] : [])];
                }
                case "sectionActivated": if (workspace.collapsed[input.sectionID] !== undefined) workspace.navigation = navigation.select(workspace.navigation, input.sectionID); return [effect("render", { area: "workspace" })];
                case "sectionNavigationRequested": if (workspace.collapsed[input.sectionID] !== undefined) { workspace.navigation = navigation.select(workspace.navigation, input.sectionID); workspace.collapsed[input.sectionID] = false; return [effect("render", { area: "workspace" }), effect("focusSection", { sectionID: input.sectionID })]; } return [];
                case "applicationPostchecksReceived": if(editor.open && input.sessionID===editor.sessionID){editor.applicationPostchecks={profile:clone(input.profile || null),error:String(input.error || "")};} return [effect("render",{area:"editor"})];
 case "editorOpened": { invalidateEditorStreams(); const server = inventory.find(item => item.name === input.name) || input.server || {}; const draft = { ...clone(server), tags: normalizeTags(server.tags) }; editor = { sessionID: editor.sessionID + 1, open: true, originalName: String(server.name || input.name || ""), applicationPostchecks:null, originalDraft: clone(draft), draft, keyReplacement: false, hostKey: null, policyContext: emptyPolicyContext() }; return [effect("render", { area: "editor" })]; }
                case "editorChanged": if (editor.open) { const previousHost = String(editor.draft?.host || "").trim(); const previousPort = normalizePort(editor.draft?.port); editor.draft = { ...editor.draft, ...(input.patch || {}) }; if (previousHost !== String(editor.draft?.host || "").trim() || previousPort !== normalizePort(editor.draft?.port)) { editor.hostKey = null; invalidateStream("hostKey"); } } return [effect("render", { area: "editor" })];
                case "editorCredentialIntentChanged": if (editor.open) editor.keyReplacement = !!input.keyReplacement; return [effect("render", { area: "editor" })];
                case "editorDiscarded": if (editor.open) { editor.draft = clone(editor.originalDraft); editor.keyReplacement = false; editor.policyContext.overrides = clone(editor.policyContext.originalOverrides); editor.hostKey = null; invalidateStream("hostKey"); } return [effect("render", { area: "editor" })];
                case "editorCloseRequested": return editorDirty() ? [effect("confirmEditorDiscard", { sessionID: editor.sessionID })] : [effect("closeEditor", { sessionID: editor.sessionID })];
                case "editorServerAccepted": if (editor.open && input.server && input.sessionID === editor.sessionID) { const acceptedDraft = { ...editor.draft, ...normalizedServerDraft(input.server), passwordReplacement: false }; editor.originalName = acceptedDraft.name; editor.originalDraft = clone(acceptedDraft); editor.draft = acceptedDraft; } return [effect("render", { area: "editor" })];
                case "editorClosed": invalidateEditorStreams(); editor = { ...editor, sessionID: editor.sessionID + 1, open: false, hostKey: null, policyContext: emptyPolicyContext() }; return [effect("render", { area: "editor" })];
                case "hostKeyReceived": if (editor.open && input.sessionID === editor.sessionID && input.host === String(editor.draft.host || "").trim() && normalizePort(input.port) === normalizePort(editor.draft.port)) editor.hostKey = { ...clone(input.hostKey), host: String(input.host), port: normalizePort(input.port) }; return received("hostKey", input.requestID, input.hostKey);
                case "hostKeyCleared": if (editor.open && (!input.sessionID || input.sessionID === editor.sessionID)) editor.hostKey = { host: String(input.host || "").trim(), port: normalizePort(input.port), checked: true, alreadyTrusted: false, fingerprint: "" }; return [effect("render", { area: "editor" })];
                case "policyContextReceived": if (editor.open && input.sessionID === editor.sessionID) { const context = input.context || {}; const overrides = clone(context.overrides || {}); editor.policyContext = { policies: clone(Array.isArray(context.policies) ? context.policies : []), overrides, originalOverrides: clone(overrides), outcome: { status: "idle", failures: [] } }; } return received("policyContext", input.requestID, input.context);
                case "policyOverrideChanged": if (editor.open) editor.policyContext.overrides[String(input.policyID || "")] = !!input.disabled; return [effect("render", { area: "policyOverrides" })];
                case "policyOverrideBatchCompleted": if (editor.open && input.sessionID === editor.sessionID) { const results = Array.isArray(input.results) ? input.results : []; const failures = []; let successes = 0; results.forEach(result => { const policyID = String(result.policyID || ""); if (result.ok) { successes++; editor.policyContext.overrides[policyID] = !!result.disabled; editor.policyContext.originalOverrides[policyID] = !!result.disabled; } else failures.push({ policyID, error: String(result.error || "unknown error") }); }); editor.policyContext.outcome = { status: failures.length ? (successes ? "partial" : "failure") : "success", failures }; } return [effect("render", { area: "policyOverrides" })];
                case "inventoryExportRequested": {
                    const projection = projectedInventory();
                    const scope = String(input.scope || "");
                    if (!["selection", "filtered", "all"].includes(scope)) return [];
                    const names = scope === "selection" ? clone(inventoryBulk.selected) : scope === "filtered" ? projection.filteredNames : [];
                    const count = scope === "all" ? inventory.length : names.length;
                    return [effect("downloadExport", { path: "/api/servers/export", filename: "inventory-v1.json", body: { scope, names, count } })];
                }
                case "auditExportRequested": {
                    if (!["json", "csv"].includes(input.format)) return [];
                    const query = audit.query;
                    const filters = Object.fromEntries([["target_name",query.targetName],["actor",query.actor],["category",query.category],["action",query.action],["status",query.status],["failure_cause",query.failureCause],["from",query.from],["to",query.to]].filter(([,value])=>value));
                    return [effect("downloadExport", { path: "/api/audit-events/export", filename: `audit-v1.${input.format}`, body: { format: input.format, filters } })];
                }
                case "auditQueryChanged": audit.query = { ...audit.query, ...(input.patch || {}) }; audit.query.page = Math.max(1, Number(audit.query.page) || 1); audit.query.pageSize = pageSizes.has(Number(audit.query.pageSize)) ? Number(audit.query.pageSize) : 20; return [effect("render", { area: "audit" })];
                case "auditSnapshotReceived": { if (input.requestID && streams.audit.inFlight !== input.requestID) return []; const data = input.data || {}; audit.items = clone(Array.isArray(data.items) ? data.items : []); audit.total = Math.max(0, Number(data.total) || 0); const pages = Math.max(1, Math.ceil(audit.total / audit.query.pageSize)); if (audit.query.page > pages) { audit.query.page = pages; return [...received("audit", input.requestID, data), ...request("audit", { query: clone(audit.query) })]; } return received("audit", input.requestID, data); }
                case "auditDetailSelected": audit.selectedID = String(input.id || ""); return [effect("render", { area: "auditDetail" })];
                case "snapshotRequested": return request(input.stream, input.payload);
                case "snapshotFailed": return failed(input.stream, input.requestID, input.error);
                case "creationValidationRequested": { const plan = commandPlan("createServer", input.payload); return [effect(plan.enabled ? "creationValidated" : "commandRejected", plan)]; }
                case "commandRequested": { const plan = commandPlan(input.command, input.payload); if (!plan.enabled) return [effect("commandRejected", plan)]; inFlightCommands.add(plan.key); inFlightCommandScopes.add(plan.scope); return [effect("executeCommand", { plan })]; }
                case "commandCompleted": case "commandPartiallyCompleted": case "commandFailed": { const plan = input.plan || {}; inFlightCommands.delete(plan.key); inFlightCommandScopes.delete(plan.scope); const failed = input.type === "commandFailed"; const partial = input.type === "commandPartiallyCompleted"; const error = failed || partial; return [effect("announce", { message: input.message || (partial ? "Manage action partially completed." : (failed ? "Manage action failed." : "Manage action completed.")), error }), ...(failed ? [] : [effect("refresh", { streams: ["inventory", "globalKey", "audit"] })])]; }
                default: return [];
            }
        }
        function getView() { return clone({ workspace: projectedWorkspace(), inventoryImport, inventoryBulk, inventory: projectedInventory(), creation: projectedCreation(), globalKeyAvailable, filters, sort, editor: projectedEditor(), audit: projectedAudit(), streams, commands: { inFlight: Array.from(inFlightCommands), scopes: Array.from(inFlightCommandScopes) } }); }
        return Object.freeze({ dispatch, getView });
    }
    return Object.freeze({ createStore, normalizePort, normalizeTags });
}));
