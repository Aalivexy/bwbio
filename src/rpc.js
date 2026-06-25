// bwbio WebView RPC runtime.
//
// This file is embedded into the Rust binary and injected into every webview
// that uses the RPC bridge. It provides a tiny request/response layer on top of
// WebView2's ExecuteScript polling, supporting both JS -> Rust and Rust -> JS
// calls.
(function () {
    "use strict";

    if (window.bwbioRpc) return;

    // JS -> Rust channel
    const outbox = [];   // requests/notifications waiting to be sent to Rust
    const pending = {};  // id -> {resolve, reject} for JS -> Rust calls

    // Rust -> JS channel
    const inbox = [];    // requests from Rust waiting to be handled by JS
    const jsPending = {}; // id -> {resolve, reject} for Rust -> JS calls

    const handlers = {}; // method -> async function, for Rust -> JS calls
    let nextId = 1;

    window.bwbioRpc = {
        /**
         * Register a handler for Rust -> JS calls.
         * The handler receives `params` and may return a value or a Promise.
         */
        register(method, handler) {
            handlers[method] = handler;
        },

        /**
         * Call an RPC method exposed by the Rust side.
         * Returns a Promise that resolves with the Rust result.
         */
        call(method, params) {
            return new Promise((resolve, reject) => {
                const id = nextId++;
                pending[id] = { resolve, reject };
                outbox.push({ id, method, params: params === undefined ? {} : params });
            });
        },

        /**
         * Send a fire-and-forget notification to Rust.
         */
        notify(method, params) {
            outbox.push({ id: null, method, params: params === undefined ? {} : params });
        },

        /**
         * Internal: Rust polls this to collect outgoing JS requests.
         */
        _collect() {
            if (outbox.length === 0) return [];
            const batch = outbox.slice();
            outbox.length = 0;
            return batch;
        },

        /**
         * Internal: Rust resolves a pending JS call.
         */
        _resolve(id, result) {
            const p = pending[id];
            if (!p) return;
            delete pending[id];
            p.resolve(result);
        },

        /**
         * Internal: Rust rejects a pending JS call.
         */
        _reject(id, error) {
            const p = pending[id];
            if (!p) return;
            delete pending[id];
            p.reject(new Error(error));
        },

        /**
         * Internal: Rust pushes a one-way notification to JS.
         */
        _handleNotification(method, params) {
            if (typeof window.bwbioRpc.onNotification === "function") {
                try {
                    window.bwbioRpc.onNotification(method, params);
                } catch (e) {
                    console.error("bwbioRpc notification handler failed:", e);
                }
            }
        },

        /**
         * Internal: Rust posts a Rust -> JS call request.
         */
        _postInbox(id, method, params) {
            inbox.push({ id, method, params: params === undefined ? {} : params });
        },

        /**
         * Internal: Rust polls this to collect Rust -> JS responses.
         */
        _collectResponses() {
            if (inbox.length === 0) return [];
            const batch = inbox.slice();
            inbox.length = 0;
            return batch;
        },

        /**
         * Internal: JS resolves a pending Rust -> JS call.
         */
        _resolveJs(id, result) {
            const p = jsPending[id];
            if (!p) return;
            delete jsPending[id];
            p.resolve(result);
        },

        /**
         * Internal: JS rejects a pending Rust -> JS call.
         */
        _rejectJs(id, error) {
            const p = jsPending[id];
            if (!p) return;
            delete jsPending[id];
            p.reject(new Error(error));
        },

        /**
         * Internal: JS-side call helper used by the Rust -> JS dispatch loop.
         */
        _callJs(id, method, params) {
            const handler = handlers[method];
            if (!handler) {
                outbox.push({ id, method: "__rpc_response", params: { id, ok: false, error: "unknown JS method: " + method } });
                return;
            }
            Promise.resolve(handler(params))
                .then(result => {
                    outbox.push({ id, method: "__rpc_response", params: { id, ok: true, result } });
                })
                .catch(e => {
                    outbox.push({ id, method: "__rpc_response", params: { id, ok: false, error: String(e.message || e) } });
                });
        }
    };

    // JS-side poll loop for Rust -> JS calls.
    setInterval(function () {
        const batch = inbox.slice();
        inbox.length = 0;
        batch.forEach(req => {
            window.bwbioRpc._callJs(req.id, req.method, req.params);
        });
    }, 50);
})();
