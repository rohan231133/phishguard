/* Client-side interactions for PhishGuard Sentinel */

document.addEventListener("DOMContentLoaded", () => {
    const scanForm = document.getElementById("scan-form");
    const urlInput = document.getElementById("url-input");
    const clearBtn = document.getElementById("clear-input-btn");
    const submitBtn = document.getElementById("scan-submit-btn");
    const clientError = document.getElementById("client-error");
    const clientErrorText = document.getElementById("client-error-text");
    const scanProgress = document.getElementById("scan-progress");
    const progressStep = document.getElementById("progress-step");
    const progressFill = document.getElementById("progress-bar-fill");

    const showClientError = (message) => {
        if (!clientError || !clientErrorText) return;
        clientErrorText.textContent = message;
        clientError.classList.remove("hidden");
    };

    const hideClientError = () => {
        if (clientError) {
            clientError.classList.add("hidden");
        }
    };

    if (clearBtn && urlInput) {
        clearBtn.addEventListener("click", () => {
            urlInput.value = "";
            hideClientError();
            urlInput.focus();
        });
    }

    // One-click synthetic sample URL chips
    document.querySelectorAll(".sample-chip").forEach((chip) => {
        chip.addEventListener("click", () => {
            const sampleUrl = chip.getAttribute("data-sample") || "";
            if (urlInput) {
                urlInput.value = sampleUrl;
                hideClientError();
                urlInput.focus();
            }
        });
    });

    // Animated scan flow using /api/scan JSON endpoint
    if (scanForm && urlInput && submitBtn && scanProgress) {
        scanForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            hideClientError();

            const rawUrl = urlInput.value.trim();
            if (!rawUrl) {
                showClientError("Please enter a URL to scan.");
                urlInput.focus();
                return;
            }

            submitBtn.disabled = true;
            scanProgress.classList.remove("hidden");

            const steps = [
                { pct: "28%", text: "Validating URL format and scheme safety..." },
                { pct: "58%", text: "Dissecting domain, subdomains, and Punycode..." },
                { pct: "84%", text: "Running 7 heuristic phishing checks..." },
                { pct: "100%", text: "Computing risk score and saving audit log..." },
            ];

            let stepIndex = 0;
            const updateStep = () => {
                if (stepIndex < steps.length) {
                    progressFill.style.width = steps[stepIndex].pct;
                    progressStep.textContent = steps[stepIndex].text;
                    stepIndex += 1;
                }
            };
            updateStep();
            const timer = setInterval(updateStep, 140);

            try {
                const [response] = await Promise.all([
                    fetch("/api/scan", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ url: rawUrl }),
                    }),
                    new Promise((resolve) => setTimeout(resolve, 480)),
                ]);

                const data = await response.json();
                clearInterval(timer);

                if (!response.ok || !data.ok) {
                    scanProgress.classList.add("hidden");
                    submitBtn.disabled = false;
                    showClientError(data.error || "Unable to analyze this URL.");
                    return;
                }

                progressFill.style.width = "100%";
                window.location.href = data.redirect_url;
            } catch (_err) {
                clearInterval(timer);
                scanProgress.classList.add("hidden");
                submitBtn.disabled = false;
                showClientError("Network error communicating with local PhishGuard server.");
            }
        });
    }

    // History table live search & risk filter
    const searchInput = document.getElementById("history-search");
    const riskSelect = document.getElementById("risk-filter");
    const historyTable = document.getElementById("history-table");
    const noMatches = document.getElementById("no-filter-matches");

    if (searchInput && riskSelect && historyTable) {
        const rows = Array.from(historyTable.querySelectorAll("tbody tr"));

        const applyFilters = () => {
            const query = searchInput.value.trim().toLowerCase();
            const risk = riskSelect.value;
            let visibleCount = 0;

            rows.forEach((row) => {
                const rowUrl = row.getAttribute("data-url") || "";
                const rowRisk = row.getAttribute("data-risk") || "";
                const matchesText = !query || rowUrl.includes(query);
                const matchesRisk = risk === "all" || rowRisk === risk;
                const show = matchesText && matchesRisk;
                row.classList.toggle("hidden", !show);
                if (show) visibleCount += 1;
            });

            if (noMatches) {
                noMatches.classList.toggle("hidden", visibleCount > 0);
            }
        };

        searchInput.addEventListener("input", applyFilters);
        riskSelect.addEventListener("change", applyFilters);
    }
});
