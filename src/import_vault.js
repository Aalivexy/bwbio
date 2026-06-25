(function () {
    "use strict";

    console.log("[bwbio] vault watcher script executing");

    if (!window.bwbioRpc) {
        console.error("[bwbio] bwbioRpc runtime is not available");
        return;
    }

    if (window.bwbioVaultWatcher) {
        console.log("[bwbio] watcher already present, skipping");
        return;
    }
    window.bwbioVaultWatcher = true;
    console.log("[bwbio] vault watcher starting");

    const CHECK_INTERVAL_MS = 500;
    const MASTER_KEY_TIMEOUT_MS = 30000;

    async function tryExtract() {
        if (typeof window.bitwardenContainerService === "undefined") {
            console.log("[bwbio] bitwardenContainerService not found yet");
            return { ready: false };
        }
        console.log("[bwbio] bitwardenContainerService found");

        const stateService = window.bitwardenContainerService.keyService.stateService;
        const masterPasswordService = window.bitwardenContainerService.keyService.masterPasswordService;

        let userId;
        try {
            userId = await stateService.getActiveUserIdFromStorage();
            console.log("[bwbio] active userId:", userId);
        } catch (e) {
            console.error("[bwbio] failed to get active userId:", e);
            return { ready: false };
        }

        try {
            const masterKey = await new Promise(function (resolve, reject) {
                let settled = false;
                const timeout = setTimeout(function () {
                    if (!settled) {
                        settled = true;
                        reject(new Error("timeout waiting for master key"));
                    }
                }, MASTER_KEY_TIMEOUT_MS);

                masterPasswordService.masterKey$(userId).subscribe({
                    next: function (v) {
                        console.log("[bwbio] masterKey$ emitted:", v ? "value" : "null");
                        if (!settled && v) {
                            settled = true;
                            clearTimeout(timeout);
                            resolve(v);
                        }
                    },
                    error: function (e) {
                        console.error("[bwbio] masterKey$ error:", e);
                        if (!settled) {
                            settled = true;
                            clearTimeout(timeout);
                            reject(e);
                        }
                    }
                });
            });

            console.log("[bwbio] decrypting userKey...");
            const userKey = await masterPasswordService.decryptUserKeyWithMasterKey(masterKey, userId);
            console.log("[bwbio] userKey decrypted, sending vault_ready");
            return { ready: true, userId: userId, userKey: userKey.keyB64 };
        } catch (e) {
            console.error("[bwbio] extract failed:", e);
            return { ready: false, error: String(e.message || e) };
        }
    }

    async function watchLoop() {
        let attempt = 0;
        while (true) {
            attempt += 1;
            console.log("[bwbio] watch attempt", attempt);
            const result = await tryExtract();
            if (result.ready) {
                console.log("[bwbio] vault_ready notify:", result.userId);
                window.bwbioRpc.notify("vault_ready", {
                    userId: result.userId,
                    userKey: result.userKey
                });
                return;
            }
            await new Promise(function (resolve) {
                setTimeout(resolve, CHECK_INTERVAL_MS);
            });
        }
    }

    watchLoop().catch(function (e) {
        console.error("[bwbio] vault watcher crashed:", e);
    });
})();
