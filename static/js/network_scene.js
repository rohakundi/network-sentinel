(function () {
    "use strict";

    const THREE_URL = "https://cdn.jsdelivr.net/npm/three@0.180.0/build/three.module.js";
    const ORBIT_CONTROLS_URL = "https://cdn.jsdelivr.net/npm/three@0.180.0/examples/jsm/controls/OrbitControls.js";
    const DEVICE_LIMIT = 300;
    const MODE_KEY = "networkSentinel.sceneMode";
    const MOTION_KEY = "networkSentinel.reduceMotion";
    const DRAG_THRESHOLD_PX = 6;

    const state = {
        initialized: false,
        loading: false,
        loadingThree: false,
        threeFailed: false,
        refreshTimer: null,
        devices: [],
        alerts: [],
        monitoring: null,
        sceneMode: "auto",
        reduceMotion: false,
        three: null,
        scene: null,
        deviceGroup: null,
        camera: null,
        renderer: null,
        controls: null,
        nodeObjects: [],
        selectedId: null,
        raycaster: null,
        pointer: null,
        pointerDownPos: null,
        resizeObserver: null,
        renderQueued: false,
        fallbackPositions: [],
        fallbackDpr: 1
    };

    function element(id) {
        return document.getElementById(id);
    }

    function deviceKey(device) {
        if (!device) return "";
        return String(
            device.identity
            || `${device.id}|${device.ip_address || ""}|${device.interface || ""}|${Boolean(device.is_demo)}`
        );
    }

    function escapeHtml(value) {
        return String(value ?? "").replace(/[&<>"']/g, (character) => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        }[character]));
    }

    function apiDate(value) {
        if (!value) return "Not recorded";
        const date = new Date(value);
        return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
    }

    async function requestJson(url) {
        const response = await fetch(url, {
            headers: { Accept: "application/json" }
        });
        let payload;
        try {
            payload = await response.json();
        } catch (error) {
            throw new Error(`The local API returned an unreadable response (${response.status}).`);
        }
        if (!response.ok) {
            throw new Error(payload?.error || `The local API returned ${response.status}.`);
        }
        return payload;
    }

    function readPreferences() {
        try {
            const sceneMode = localStorage.getItem(MODE_KEY) || "auto";
            return {
                sceneMode: ["auto", "3d", "2d"].includes(sceneMode)
                    ? sceneMode
                    : "auto",
                reduceMotion: localStorage.getItem(MOTION_KEY) === "true"
            };
        } catch (error) {
            return { sceneMode: "auto", reduceMotion: false };
        }
    }

    function matchingAlert(device) {
        return state.alerts.find((alert) => (
            alert.ip_address === device.ip_address
            && (alert.interface || "") === (device.interface || "")
            && Boolean(alert.is_demo) === Boolean(device.is_demo)
        ));
    }

    function trustColor(device) {
        if (device.is_demo) return "#ba8cff";
        if (matchingAlert(device) || device.trust_status === "Mismatch") {
            return "#ff657c";
        }
        if (device.trust_status === "Trusted") return "#37e0bd";
        return "#60a8ff";
    }

    function classificationLabel(device) {
        return String(device.classification || "unknown").replaceAll("_", " ");
    }

    function visibleDevices() {
        const filter = element("scene-data-filter")?.value || "all";
        const devices = state.devices.filter((device) => (
            filter === "all"
            || (filter === "demo" && device.is_demo)
            || (filter === "live" && !device.is_demo)
        ));
        return devices
            .slice()
            .sort((left, right) => (
                new Date(right.last_seen || 0) - new Date(left.last_seen || 0)
            ))
            .slice(0, DEVICE_LIMIT);
    }

    function updateSummary() {
        const liveCount = state.devices.filter((device) => !device.is_demo).length;
        const demoCount = state.devices.filter((device) => device.is_demo).length;
        const liveAlerts = state.alerts.filter((alert) => !alert.is_demo).length;
        const demoAlerts = state.alerts.filter((alert) => alert.is_demo).length;
        const liveEl = element("scene-live-count");
        const demoEl = element("scene-demo-count");
        const alertEl = element("scene-alert-count");
        const dirEl = element("scene-directory-count");
        if (liveEl) liveEl.textContent = liveCount;
        if (demoEl) demoEl.textContent = demoCount;
        if (alertEl) alertEl.textContent = liveAlerts + demoAlerts;
        if (dirEl) {
            const directoryCount = state.devices.length;
            dirEl.textContent = (
                `${directoryCount} ${directoryCount === 1 ? "record" : "records"}`
            );
        }
    }

    function renderInspector(device) {
        const title = element("scene-inspector-title");
        const hint = element("scene-inspector-hint");
        const fields = element("scene-inspector-fields");
        const sourceEl = element("scene-inspector-source");
        if (!title || !hint || !fields) return;

        if (!device) {
            title.textContent = "Select an observed node";
            hint.textContent = "Choose a node in the scene or device directory to inspect its recorded details.";
            fields.hidden = true;
            if (sourceEl) {
                sourceEl.textContent = "No selection";
                sourceEl.classList.remove("is-demo");
            }
            return;
        }

        title.textContent = device.hostname || device.ip_address || device.identity || `Device ${device.id}`;
        hint.textContent = device.is_demo
            ? "Synthetic Demo Mode record — not a live network observation."
            : device.classification_reason || device.identity_reason || "Observed device; identity evidence is limited.";
        fields.hidden = false;
        if (sourceEl) {
            sourceEl.textContent = device.is_demo
                ? "DEMO DATA · SYNTHETIC"
                : (device.source_types || [device.source_type || "unknown"])
                    .map((source) => String(source).replaceAll("_", " "))
                    .join(" · ");
            sourceEl.classList.toggle("is-demo", Boolean(device.is_demo));
        }

        const setField = (id, text) => {
            const node = element(id);
            if (node) node.textContent = text;
        };
        setField("inspector-ip", (
            (device.ip_addresses || [device.ip_address]).filter(Boolean).join(", ")
            || "Unavailable"
        ));
        setField("inspector-mac", device.mac_address || "Unavailable");
        setField("inspector-classification", classificationLabel(device));
        setField("inspector-trust", device.is_demo
            ? `Demo · ${device.trust_status || "Untrusted"}`
            : (device.trust_status || "Untrusted"));
        setField("inspector-network", [
            device.network_profile || "Unassigned profile",
            device.interface || "Interface unknown"
        ].join(" · "));
        setField("inspector-last-seen", apiDate(
            device.last_seen || device.last_observed_at
        ));
        setField("inspector-confidence", (
            `${Math.round((device.confidence || 0) * 100)}% · ${device.visibility || "unknown"}`
        ));
    }

    function selectDevice(device) {
        state.selectedId = device ? deviceKey(device) : null;
        renderInspector(device);
        renderDirectory();
        renderFallback();
        if (state.renderer) buildDeviceMeshes();
    }

    function renderDirectory() {
        const list = element("scene-device-list");
        if (!list) return;
        const devices = visibleDevices();
        const dirCount = element("scene-directory-count");
        if (dirCount && state.devices.length > DEVICE_LIMIT) {
            dirCount.textContent = (
                `Showing ${devices.length} of ${state.devices.length} records`
            );
        }
        if (!devices.length) {
            list.innerHTML = '<p class="scene-empty-note">No devices match this view. Live inventory remains available on Network devices.</p>';
            return;
        }
        list.innerHTML = devices.map((device) => {
            const selected = deviceKey(device) === state.selectedId;
            const trustLabel = device.is_demo
                ? "Demo"
                : (device.trust_status || "Untrusted");
            const displayName = device.hostname || device.ip_address || device.identity || `Device ${device.id}`;
            return `
                <button class="scene-device-entry ${selected ? "is-selected" : ""} ${device.is_demo ? "is-demo" : ""}"
                    type="button" data-scene-device="${escapeHtml(deviceKey(device))}">
                    <span class="device-entry-mark ${device.is_demo ? "mark-demo" : `mark-${String(device.trust_status || "untrusted").toLowerCase()}`}"></span>
                    <span class="device-entry-copy">
                        <strong>${escapeHtml(displayName)}</strong>
                        <small>${escapeHtml(device.is_demo ? "Synthetic Demo" : (device.interface || "Default"))} · ${escapeHtml(classificationLabel(device))}</small>
                    </span>
                    <span class="device-entry-status">${escapeHtml(trustLabel)}</span>
                </button>
            `;
        }).join("");
    }

    function renderAlerts() {
        const container = element("scene-alert-list");
        if (!container) return;
        const sorted = state.alerts
            .slice()
            .sort((left, right) => (
                new Date(right.created_at || 0) - new Date(left.created_at || 0)
            ))
            .slice(0, 5);
        const alertCountEl = element("scene-alert-count");
        if (alertCountEl) {
            alertCountEl.textContent = state.alerts.length;
        }
        if (!sorted.length) {
            container.innerHTML = '<p class="scene-empty-note">No recorded alerts. This is not a guarantee of network safety.</p>';
            return;
        }
        container.innerHTML = sorted.map((alert) => {
            const device = state.devices.find((item) => (
                item.ip_address === alert.ip_address
                && (item.interface || "") === (alert.interface || "")
                && Boolean(item.is_demo) === Boolean(alert.is_demo)
            ));
            return `
                <button class="scene-alert-entry ${alert.is_demo ? "is-demo" : ""}"
                    type="button" ${device ? `data-scene-device="${escapeHtml(deviceKey(device))}"` : "disabled"}>
                    <span class="alert-entry-mark ${alert.is_demo ? "mark-demo" : "mark-alert"}"><i class="bi bi-exclamation" aria-hidden="true"></i></span>
                    <span class="alert-entry-copy">
                        <strong>${escapeHtml(alert.severity || "Alert")} · ${escapeHtml(String(alert.event_type || alert.alert_type || "Recorded alert").replaceAll("_", " "))}</strong>
                        <small>${escapeHtml(alert.ip_address || "IP unavailable")} · ${escapeHtml(alert.is_demo ? "Demo Mode (synthetic)" : alert.interface || "Interface unavailable")}</small>
                    </span>
                </button>
            `;
        }).join("");
    }

    function setSceneMessage(message, isError) {
        const status = element("scene-load-status");
        if (!status) return;
        status.textContent = message;
        status.classList.toggle("is-error", Boolean(isError));
        status.hidden = !message;
    }

    function drawGrid(context, width, height, dpr) {
        const gradient = context.createRadialGradient(
            width * 0.52, height * 0.48, 10 * dpr,
            width * 0.52, height * 0.48, Math.max(width, height) * 0.68
        );
        gradient.addColorStop(0, "#10273a");
        gradient.addColorStop(1, "#07111e");
        context.fillStyle = gradient;
        context.fillRect(0, 0, width, height);

        context.strokeStyle = "rgba(90, 163, 197, 0.08)";
        context.lineWidth = Math.max(1, dpr * 0.75);
        const step = 38 * dpr;
        for (let x = 0; x < width; x += step) {
            context.beginPath();
            context.moveTo(x, 0);
            context.lineTo(x, height);
            context.stroke();
        }
        for (let y = 0; y < height; y += step) {
            context.beginPath();
            context.moveTo(0, y);
            context.lineTo(width, y);
            context.stroke();
        }
        context.strokeStyle = "rgba(57, 191, 208, 0.13)";
        for (const radius of [Math.min(width, height) * 0.18, Math.min(width, height) * 0.34]) {
            context.beginPath();
            context.ellipse(width / 2, height / 2, radius * 1.32, radius, 0, 0, Math.PI * 2);
            context.stroke();
        }
    }

    function fallbackPoint(index, count, width, height) {
        if (count <= 1) {
            return { x: width / 2, y: height / 2 };
        }
        const angle = index * 2.399963229728653;
        const spread = Math.sqrt((index + 0.8) / count);
        const radius = Math.min(width * 0.34, height * 0.32) * spread;
        return {
            x: width / 2 + Math.cos(angle) * radius * 1.28,
            y: height / 2 + Math.sin(angle) * radius
        };
    }

    function renderFallback() {
        const canvas = element("network-map-fallback");
        if (!canvas || canvas.hidden) return;
        const rect = canvas.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) return;
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        const width = Math.max(1, Math.floor(rect.width * dpr));
        const height = Math.max(1, Math.floor(rect.height * dpr));
        canvas.width = width;
        canvas.height = height;
        state.fallbackDpr = dpr;
        const context = canvas.getContext("2d");
        if (!context) {
            setSceneMessage("Canvas rendering is unavailable in this browser.", true);
            return;
        }
        drawGrid(context, width, height, dpr);
        const devices = visibleDevices();
        state.fallbackPositions = [];

        if (!devices.length) {
            context.fillStyle = "rgba(182, 212, 228, 0.72)";
            context.font = `${Math.round(12 * dpr)}px "IBM Plex Mono", Consolas, monospace`;
            context.textAlign = "center";
            context.textBaseline = "middle";
            context.fillText("No observed devices match the current filter.", width / 2, height / 2);
            return;
        }

        const showLabels = devices.length <= 24;
        devices.forEach((device, index) => {
            const point = fallbackPoint(index, devices.length, width, height);
            const selected = deviceKey(device) === state.selectedId;
            const alert = matchingAlert(device);
            const color = trustColor(device);
            state.fallbackPositions.push({ ...point, device });

            if (device.is_demo) {
                context.save();
                context.setLineDash([4 * dpr, 3 * dpr]);
                context.beginPath();
                context.arc(point.x, point.y, (selected ? 18 : 13) * dpr, 0, Math.PI * 2);
                context.strokeStyle = "rgba(186, 140, 255, 0.72)";
                context.lineWidth = 1.4 * dpr;
                context.stroke();
                context.restore();
            }

            if (alert) {
                context.beginPath();
                context.arc(point.x, point.y, (selected ? 15 : 11) * dpr, 0, Math.PI * 2);
                context.strokeStyle = device.is_demo
                    ? "rgba(186, 140, 255, 0.92)"
                    : "rgba(255, 101, 124, 0.92)";
                context.lineWidth = 2 * dpr;
                context.stroke();
            }

            if (selected) {
                context.beginPath();
                context.arc(point.x, point.y, 19 * dpr, 0, Math.PI * 2);
                context.strokeStyle = "rgba(80, 227, 218, 0.9)";
                context.lineWidth = 1.6 * dpr;
                context.stroke();
            }

            context.beginPath();
            context.arc(point.x, point.y, (selected ? 8 : 6) * dpr, 0, Math.PI * 2);
            context.fillStyle = color;
            context.shadowColor = color;
            context.shadowBlur = (selected ? 18 : 10) * dpr;
            context.fill();
            context.shadowBlur = 0;

            if (showLabels) {
                const label = device.is_demo
                    ? `DEMO · ${device.ip_address || ""}`
                    : (device.hostname || device.ip_address || `Node ${device.id}`);
                context.font = `${Math.round(10 * dpr)}px "IBM Plex Mono", Consolas, monospace`;
                context.textAlign = "center";
                context.textBaseline = "top";
                context.fillStyle = device.is_demo
                    ? "rgba(216, 190, 255, 0.95)"
                    : "rgba(210, 232, 244, 0.9)";
                context.fillText(label, point.x, point.y + (selected ? 22 : 16) * dpr);
            }
        });
    }

    function disposeGroup(group) {
        if (!group) return;
        while (group.children.length) {
            const child = group.children.pop();
            child.traverse((object) => {
                if (object.geometry) object.geometry.dispose();
                if (object.material) {
                    if (Array.isArray(object.material)) {
                        object.material.forEach((material) => material.dispose());
                    } else {
                        object.material.dispose();
                    }
                }
            });
        }
    }

    function positionFor(index, count) {
        if (count <= 1) {
            return { x: 0, y: 0, z: 0 };
        }
        const goldenAngle = Math.PI * (3 - Math.sqrt(5));
        const y = 1 - ((index / Math.max(count - 1, 1)) * 2);
        const radiusAtY = Math.sqrt(Math.max(0, 1 - y * y));
        const angle = goldenAngle * index;
        const shell = count <= 8 ? 2.15 : 2.35 + ((index % 5) * 0.28);
        return {
            x: Math.cos(angle) * radiusAtY * shell,
            y: y * shell * 0.65,
            z: Math.sin(angle) * radiusAtY * shell
        };
    }

    function geometryFor(THREE, classification, isDemo) {
        if (isDemo) {
            return new THREE.OctahedronGeometry(0.19, 0);
        }
        switch (classification) {
            case "this_computer":
                return new THREE.BoxGeometry(0.28, 0.28, 0.28);
            case "likely_gateway":
                return new THREE.OctahedronGeometry(0.23, 0);
            case "virtual_interface":
                return new THREE.TetrahedronGeometry(0.24, 0);
            case "remote_observed":
                return new THREE.IcosahedronGeometry(0.19, 1);
            default:
                return new THREE.SphereGeometry(0.17, 14, 12);
        }
    }

    function buildDeviceMeshes() {
        if (!state.three || !state.scene || !state.deviceGroup) return;
        const THREE = state.three;
        disposeGroup(state.deviceGroup);
        state.nodeObjects = [];
        const devices = visibleDevices();
        devices.forEach((device, index) => {
            const key = deviceKey(device);
            const isSelected = key === state.selectedId;
            const color = trustColor(device);
            const material = new THREE.MeshStandardMaterial({
                color,
                emissive: color,
                emissiveIntensity: isSelected ? 0.65 : (device.is_demo ? 0.35 : 0.25),
                metalness: device.is_demo ? 0.15 : 0.34,
                roughness: device.is_demo ? 0.55 : 0.32,
                transparent: Boolean(device.is_demo),
                opacity: device.is_demo ? 0.88 : 1.0
            });
            const mesh = new THREE.Mesh(
                geometryFor(THREE, device.classification, Boolean(device.is_demo)),
                material
            );
            const pos = positionFor(index, devices.length);
            mesh.position.set(pos.x, pos.y, pos.z);
            const scale = isSelected ? 1.45 : 1;
            mesh.scale.set(scale, scale, scale);
            mesh.userData.device = device;
            state.deviceGroup.add(mesh);
            state.nodeObjects.push(mesh);

            if (device.is_demo) {
                const demoHalo = new THREE.Mesh(
                    new THREE.TorusGeometry(0.32 * scale, 0.01, 6, 32),
                    new THREE.MeshBasicMaterial({
                        color: 0xba8cff,
                        wireframe: true,
                        transparent: true,
                        opacity: 0.65
                    })
                );
                demoHalo.position.copy(mesh.position);
                demoHalo.rotation.x = Math.PI / 2;
                state.deviceGroup.add(demoHalo);
            }

            if (matchingAlert(device)) {
                const ringColor = device.is_demo ? 0xba8cff : 0xff657c;
                const ring = new THREE.Mesh(
                    new THREE.TorusGeometry(0.28 * scale, 0.016, 6, 32),
                    new THREE.MeshBasicMaterial({
                        color: ringColor,
                        transparent: true,
                        opacity: 0.88
                    })
                );
                ring.position.copy(mesh.position);
                ring.rotation.x = Math.PI / 2.7;
                state.deviceGroup.add(ring);
            }

            if (isSelected) {
                const selectRing = new THREE.Mesh(
                    new THREE.TorusGeometry(0.42, 0.018, 8, 40),
                    new THREE.MeshBasicMaterial({
                        color: 0x50e3da,
                        transparent: true,
                        opacity: 0.92
                    })
                );
                selectRing.position.copy(mesh.position);
                selectRing.rotation.x = Math.PI / 3;
                state.deviceGroup.add(selectRing);
            }
        });
        renderFallback();
        requestRender();
    }

    function requestRender() {
        if (!state.renderer || state.renderQueued) return;
        state.renderQueued = true;
        requestAnimationFrame(() => {
            state.renderQueued = false;
            if (!state.renderer || !state.camera || !state.scene) return;
            if (state.controls) state.controls.update();
            state.renderer.render(state.scene, state.camera);
        });
    }

    function resizeScene() {
        if (!state.renderer || !state.camera) {
            renderFallback();
            return;
        }
        const viewport = element("network-scene-viewport");
        if (!viewport) return;
        const width = Math.max(1, viewport.clientWidth);
        const height = Math.max(1, viewport.clientHeight);
        state.camera.aspect = width / height;
        state.camera.updateProjectionMatrix();
        state.renderer.setSize(width, height, false);
        requestRender();
    }

    function initializeThree(THREE, OrbitControls) {
        const viewport = element("network-scene-viewport");
        if (!viewport) throw new Error("Viewport element missing");
        const renderer = new THREE.WebGLRenderer({
            antialias: true,
            alpha: true,
            powerPreference: "low-power"
        });
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
        renderer.setSize(Math.max(1, viewport.clientWidth), Math.max(1, viewport.clientHeight), false);
        renderer.domElement.id = "network-map-webgl";
        renderer.domElement.setAttribute("role", "img");
        renderer.domElement.setAttribute(
            "aria-label",
            "Interactive three-dimensional field of observed network devices"
        );
        viewport.insertBefore(renderer.domElement, element("scene-load-status"));

        const scene = new THREE.Scene();
        const camera = new THREE.PerspectiveCamera(
            42,
            Math.max(1, viewport.clientWidth) / Math.max(viewport.clientHeight, 1),
            0.1,
            100
        );
        camera.position.set(0, 0.9, 8.2);
        scene.add(new THREE.AmbientLight(0x9ac4e8, 1.6));
        const keyLight = new THREE.PointLight(0x32d4d0, 38, 22);
        keyLight.position.set(3.2, 3.8, 5);
        scene.add(keyLight);
        const fillLight = new THREE.PointLight(0x537fff, 24, 20);
        fillLight.position.set(-4, -2, 2);
        scene.add(fillLight);

        const floor = new THREE.GridHelper(13, 26, 0x1e6177, 0x164254);
        floor.position.y = -2.6;
        if (floor.material) {
            floor.material.transparent = true;
            floor.material.opacity = 0.32;
        }
        scene.add(floor);

        const orbitGuide = new THREE.Mesh(
            new THREE.TorusGeometry(3.2, 0.008, 4, 120),
            new THREE.MeshBasicMaterial({
                color: 0x2d8195,
                transparent: true,
                opacity: 0.22
            })
        );
        orbitGuide.rotation.x = Math.PI / 2.5;
        scene.add(orbitGuide);

        const controls = new OrbitControls(camera, renderer.domElement);
        controls.enableDamping = !state.reduceMotion;
        controls.dampingFactor = 0.075;
        controls.enableRotate = true;
        controls.enableZoom = true;
        controls.enablePan = false;
        controls.minDistance = 3.2;
        controls.maxDistance = 17;
        controls.target.set(0, 0, 0);
        controls.addEventListener("change", requestRender);

        state.three = THREE;
        state.scene = scene;
        state.deviceGroup = new THREE.Group();
        scene.add(state.deviceGroup);
        state.camera = camera;
        state.renderer = renderer;
        state.controls = controls;
        state.raycaster = new THREE.Raycaster();
        state.pointer = new THREE.Vector2();

        renderer.domElement.addEventListener("pointerdown", onPointerDown);
        renderer.domElement.addEventListener("click", onSceneClick);
        renderer.domElement.addEventListener("webglcontextlost", (event) => {
            event.preventDefault();
            state.threeFailed = true;
            setSceneMessage("2D fallback active · WebGL context was lost", true);
            const fallback = element("network-map-fallback");
            if (fallback) fallback.hidden = false;
            renderer.domElement.hidden = true;
            renderFallback();
        });

        if (window.ResizeObserver) {
            state.resizeObserver = new ResizeObserver(resizeScene);
            state.resizeObserver.observe(viewport);
        } else {
            window.addEventListener("resize", resizeScene);
        }
        const fallback = element("network-map-fallback");
        if (fallback) fallback.hidden = true;
        buildDeviceMeshes();
        resizeScene();
    }

    function onPointerDown(event) {
        state.pointerDownPos = { x: event.clientX, y: event.clientY };
    }

    function onSceneClick(event) {
        if (!state.raycaster || !state.renderer || !state.camera) return;
        if (state.pointerDownPos) {
            const moved = Math.hypot(
                event.clientX - state.pointerDownPos.x,
                event.clientY - state.pointerDownPos.y
            );
            state.pointerDownPos = null;
            if (moved > DRAG_THRESHOLD_PX) return;
        }
        const rect = state.renderer.domElement.getBoundingClientRect();
        state.pointer.x = ((event.clientX - rect.left) / Math.max(rect.width, 1)) * 2 - 1;
        state.pointer.y = -((event.clientY - rect.top) / Math.max(rect.height, 1)) * 2 + 1;
        state.raycaster.setFromCamera(state.pointer, state.camera);
        const hit = state.raycaster.intersectObjects(state.nodeObjects, false)[0];
        if (hit && hit.object.userData.device) {
            selectDevice(hit.object.userData.device);
        }
    }

    async function ensureThreeLoaded() {
        if (state.renderer || state.loadingThree || state.threeFailed) {
            return Boolean(state.renderer);
        }
        state.loadingThree = true;
        setSceneMessage("Loading interactive 3D scene…", false);
        try {
            const { THREE, OrbitControls } = await loadThree();
            initializeThree(THREE, OrbitControls);
            return true;
        } catch (error) {
            state.threeFailed = true;
            return false;
        } finally {
            state.loadingThree = false;
        }
    }

    function sceneStatusText() {
        if (state.sceneMode === "2d") {
            return "2D view · click a node below or on the canvas";
        }
        if (state.renderer) {
            return "3D scene · drag to rotate · scroll to zoom · click node to inspect";
        }
        return "2D fallback active · WebGL or the Three.js CDN is unavailable";
    }

    async function applyMode() {
        const select = element("scene-display-mode");
        if (select) state.sceneMode = select.value;

        if (state.sceneMode !== "2d" && !state.renderer && !state.threeFailed) {
            await ensureThreeLoaded();
        }

        const useThree = Boolean(state.renderer) && state.sceneMode !== "2d";
        const canvas = element("network-map-fallback");
        const webglCanvas = element("network-map-webgl");
        if (canvas) canvas.hidden = useThree;
        if (webglCanvas) webglCanvas.hidden = !useThree;
        if (state.controls) state.controls.enabled = useThree;

        if (useThree) {
            setSceneMessage(sceneStatusText(), false);
            resizeScene();
        } else {
            renderFallback();
            setSceneMessage(sceneStatusText(), false);
        }
    }

    async function loadThree() {
        const modules = await Promise.all([
            import(THREE_URL),
            import(ORBIT_CONTROLS_URL)
        ]);
        return {
            THREE: modules[0],
            OrbitControls: modules[1].OrbitControls
        };
    }

    function renderAlertAndDeviceViews() {
        updateSummary();
        renderAlerts();
        renderDirectory();
        renderInspector(
            state.devices.find((device) => deviceKey(device) === state.selectedId)
            || null
        );
        buildDeviceMeshes();
    }

    async function refreshFromApi() {
        if (state.loading) return;
        state.loading = true;
        try {
            const [devicePayload, alertPayload, monitoring] = await Promise.all([
                requestJson("/api/devices"),
                requestJson("/api/alerts?limit=500"),
                requestJson("/api/monitoring/status")
            ]);
            state.devices = devicePayload.items || [];
            state.alerts = alertPayload.items || [];
            state.monitoring = monitoring;
            renderAlertAndDeviceViews();
            setMonitoringStatus(monitoring);
            if (!state.loadingThree) {
                setSceneMessage(sceneStatusText(), false);
            }
        } catch (error) {
            setSceneMessage(`Could not load local network data: ${error.message}`, true);
        } finally {
            state.loading = false;
        }
    }

    async function initialize() {
        if (state.initialized || !element("network-scene-viewport")) return;
        state.initialized = true;
        const preferences = readPreferences();
        state.sceneMode = preferences.sceneMode;
        state.reduceMotion = preferences.reduceMotion;
        const modeSelect = element("scene-display-mode");
        if (modeSelect) modeSelect.value = state.sceneMode;

        modeSelect?.addEventListener("change", () => {
            if (modeSelect.value !== "2d") {
                state.threeFailed = false;
            }
            applyMode();
        });
        element("scene-data-filter")?.addEventListener("change", renderAlertAndDeviceViews);
        element("scene-refresh")?.addEventListener("click", () => {
            state.threeFailed = false;
            refreshFromApi().then(() => applyMode());
        });
        element("scene-reset-view")?.addEventListener("click", () => {
            if (state.controls && state.camera) {
                state.camera.position.set(0, 0.9, 8.2);
                state.controls.target.set(0, 0, 0);
                state.controls.update();
                state.controls.reset();
            }
            renderFallback();
            requestRender();
        });
        element("scene-device-list")?.addEventListener("click", (event) => {
            const button = event.target.closest("[data-scene-device]");
            if (!button) return;
            const device = state.devices.find(
                (item) => deviceKey(item) === button.dataset.sceneDevice
            );
            if (device) selectDevice(device);
        });
        element("scene-alert-list")?.addEventListener("click", (event) => {
            const button = event.target.closest("[data-scene-device]");
            if (!button) return;
            const device = state.devices.find(
                (item) => deviceKey(item) === button.dataset.sceneDevice
            );
            if (device) selectDevice(device);
        });
        element("network-map-fallback")?.addEventListener("click", (event) => {
            const rect = event.currentTarget.getBoundingClientRect();
            const scaleX = event.currentTarget.width / Math.max(rect.width, 1);
            const scaleY = event.currentTarget.height / Math.max(rect.height, 1);
            const x = (event.clientX - rect.left) * scaleX;
            const y = (event.clientY - rect.top) * scaleY;
            const hitRadius = 22 * (state.fallbackDpr || 1);
            const hit = state.fallbackPositions.find((point) => (
                Math.hypot(point.x - x, point.y - y) < hitRadius
            ));
            if (hit) selectDevice(hit.device);
            else selectDevice(null);
        });
        window.addEventListener("network-sentinel-settings", (event) => {
            const detail = event.detail || {};
            state.sceneMode = detail.sceneMode || "auto";
            state.reduceMotion = Boolean(detail.reduceMotion);
            if (modeSelect) modeSelect.value = state.sceneMode;
            if (state.controls) {
                state.controls.enableDamping = !state.reduceMotion;
            }
            if (state.sceneMode !== "2d") state.threeFailed = false;
            applyMode();
        });
        window.addEventListener("resize", () => {
            if (!state.renderer || state.sceneMode === "2d") renderFallback();
        });

        const filter = element("scene-data-filter");
        if (filter) filter.value = "all";

        await refreshFromApi();
        await applyMode();
    }

    function refresh() {
        if (!state.initialized) return;
        window.clearTimeout(state.refreshTimer);
        state.refreshTimer = window.setTimeout(refreshFromApi, 450);
    }

    function setMonitoringStatus(status) {
        const label = element("scene-monitor-status");
        if (!status || !label) return;
        const stateLabel = status.state || "unknown";
        label.textContent = (
            stateLabel === "running"
                ? `MONITORING · ${status.interface || "interface"}`
                : `MONITOR ${stateLabel.toUpperCase()}`
        );
        if (label.parentElement) {
            label.parentElement.dataset.state = stateLabel;
        }
    }

    window.NetworkSentinelScene = {
        initialize,
        refresh,
        setMonitoringStatus
    };
})();
