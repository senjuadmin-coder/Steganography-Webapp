document.addEventListener('DOMContentLoaded', () => {
    // Password reveal toggles
    document.querySelectorAll('[data-toggle-password]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const target = document.getElementById(btn.dataset.togglePassword);
            if (!target) return;
            const isPass = target.type === 'password';
            target.type = isPass ? 'text' : 'password';
            btn.textContent = isPass ? 'Hide' : 'Show';
        });
    });

    // Copy to clipboard buttons
    document.querySelectorAll('[data-copy-target]').forEach((btn) => {
        btn.addEventListener('click', async () => {
            const el = document.getElementById(btn.dataset.copyTarget);
            if (!el) return;
            try {
                await navigator.clipboard.writeText(el.textContent);
                const prev = btn.textContent;
                btn.textContent = 'Copied!';
                setTimeout(() => { btn.textContent = prev; }, 1600);
            } catch (_) {
                btn.textContent = 'Select & Copy';
            }
        });
    });

    // Drag and drop zones with image dimensions readout
    const coverState = { width: 0, height: 0 };

    function formatBytes(bytes) {
        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
        return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    }

    function updateCapacityMeter() {
        const meter = document.getElementById('capacity-panel');
        if (!meter) return;
        const bpcEl = document.getElementById('bpc-select');
        const bpc = bpcEl ? parseInt(bpcEl.value, 10) || 1 : 1;
        const capBytes = coverState.width && coverState.height
            ? Math.max(0, Math.floor((coverState.width * coverState.height * 3 * bpc) / 8) - 18)
            : 0;

        let payloadBytes = 0;
        const modeInput = document.getElementById('payload-mode-input');
        const mode = modeInput ? modeInput.value : 'text';
        if (mode === 'file') {
            const sf = document.getElementById('secret-file-input');
            if (sf && sf.files && sf.files[0]) {
                payloadBytes = sf.files[0].size + 64;
            }
        } else {
            const txt = document.getElementById('secret-text-input');
            if (txt) {
                payloadBytes = new TextEncoder().encode(txt.value).length;
            }
        }

        const passEl = document.getElementById('stego-password');
        if (passEl && passEl.value.length > 0 && payloadBytes > 0) {
            payloadBytes += 44; // Salt + Nonce + GCM tag overhead
        }

        const capText = document.getElementById('capacity-text');
        const fill = document.getElementById('capacity-fill');
        if (!capText || !fill) return;

        if (!capBytes) {
            capText.textContent = `Payload: ${formatBytes(payloadBytes)} • Upload a cover image to calculate capacity`;
            fill.style.width = '0%';
            fill.className = 'capacity-fill';
            return;
        }

        const pct = Math.min(100, Math.round((payloadBytes / capBytes) * 1000) / 10);
        capText.textContent = `Payload: ${formatBytes(payloadBytes)} / Max Capacity: ${formatBytes(capBytes)} (${pct}%)`;
        fill.style.width = `${pct}%`;
        fill.className = 'capacity-fill' + (payloadBytes > capBytes ? ' over' : pct > 75 ? ' warn' : '');
    }

    document.querySelectorAll('.dropzone').forEach((zone) => {
        const input = zone.querySelector('input[type="file"]');
        const previewId = zone.dataset.preview;
        const preview = previewId ? document.getElementById(previewId) : null;
        if (!input) return;

        const handleFiles = (files) => {
            if (!files || !files[0]) return;
            const file = files[0];
            if (preview) {
                const thumb = preview.querySelector('.preview-thumb');
                const title = preview.querySelector('.preview-name');
                const info = preview.querySelector('.preview-info');
                if (title) title.textContent = file.name;
                if (info) info.textContent = `${formatBytes(file.size)}`;
                preview.classList.add('visible');

                if (file.type.startsWith('image/') && thumb) {
                    const url = URL.createObjectURL(file);
                    thumb.src = url;
                    thumb.onload = () => {
                        if (info) {
                            info.textContent = `${thumb.naturalWidth} × ${thumb.naturalHeight} px • ${formatBytes(file.size)}`;
                        }
                        if (zone.dataset.capacitySource === 'true') {
                            coverState.width = thumb.naturalWidth;
                            coverState.height = thumb.naturalHeight;
                            updateCapacityMeter();
                        }
                        URL.revokeObjectURL(url);
                    };
                }
            }
            if (input.id === 'secret-file-input') {
                updateCapacityMeter();
            }
        };

        input.addEventListener('change', () => handleFiles(input.files));
        zone.addEventListener('dragover', (e) => {
            e.preventDefault();
            zone.classList.add('dragover');
        });
        zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
        zone.addEventListener('drop', (e) => {
            e.preventDefault();
            zone.classList.remove('dragover');
            if (e.dataTransfer.files && e.dataTransfer.files.length) {
                input.files = e.dataTransfer.files;
                handleFiles(input.files);
            }
        });
    });

    // Tabs for payload mode / image stego / forensics
    document.querySelectorAll('[data-tab-group]').forEach((group) => {
        const groupName = group.dataset.tabGroup;
        const buttons = group.querySelectorAll('[data-tab-target]');
        buttons.forEach((btn) => {
            btn.addEventListener('click', () => {
                buttons.forEach((b) => b.classList.remove('active'));
                btn.classList.add('active');
                const targetId = btn.dataset.tabTarget;
                document.querySelectorAll(`[data-tab-panel="${groupName}"]`).forEach((panel) => {
                    panel.style.display = panel.id === targetId ? 'block' : 'none';
                });
                const modeInput = document.getElementById('payload-mode-input');
                if (modeInput && btn.dataset.modeValue) {
                    modeInput.value = btn.dataset.modeValue;
                    updateCapacityMeter();
                }
                const actionInput = document.getElementById('image-stego-action');
                if (actionInput && btn.dataset.actionValue) {
                    actionInput.value = btn.dataset.actionValue;
                }
            });
        });
    });

    const txtEl = document.getElementById('secret-text-input');
    const bpcEl = document.getElementById('bpc-select');
    const passEl = document.getElementById('stego-password');
    if (txtEl) txtEl.addEventListener('input', updateCapacityMeter);
    if (bpcEl) bpcEl.addEventListener('change', updateCapacityMeter);
    if (passEl) {
        passEl.addEventListener('input', () => {
            updateCapacityMeter();
            const scatterCheck = document.getElementById('scatter-check');
            if (scatterCheck && !passEl.value) {
                scatterCheck.checked = false;
            }
        });
    }
    updateCapacityMeter();
});
