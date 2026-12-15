// Validate the native observer's snapshot before it can hide pending work.
export function parseSnapshot(value) {
    const text = (item, limit) => typeof item === 'string' && item.length <= limit &&
        !/[\u0000-\u001f\u007f]/u.test(item);
    if (value?.schema !== 'airlock.startup-panel.v1' ||
        !text(value.boot_id, 255) || typeof value.complete !== 'boolean' ||
        typeof value.attention !== 'boolean' || !text(value.detail, 512) ||
        !Array.isArray(value.guests) || value.guests.length > 128)
        throw new Error('Invalid startup status');

    const names = new Set();
    const guests = value.guests.map(guest => {
        if (!text(guest.name, 63) || !/^[a-zA-Z][a-zA-Z0-9_.-]*$/u.test(guest.name) ||
            names.has(guest.name) || !text(guest.detail, 512) ||
            !['waiting', 'starting', 'loading', 'ready', 'failed'].includes(guest.phase))
            throw new Error('Invalid guest startup status');
        names.add(guest.name);
        return {name: guest.name, phase: guest.phase, detail: guest.detail};
    });
    if (value.complete && (value.attention || guests.some(guest => guest.phase !== 'ready')))
        throw new Error('Startup completed with unavailable guests');

    return {bootId: value.boot_id, complete: value.complete, attention: value.attention,
        detail: value.detail, guests};
}

// Elapsed time explains a long wait without presenting an invented percentage or estimate.
export function elapsedText(seconds) {
    seconds = Math.max(0, Math.floor(seconds));
    const minutes = Math.floor(seconds / 60);
    return minutes ? `${minutes}m ${seconds % 60}s elapsed` : `${seconds}s elapsed`;
}

// One sender is one airlock-launch-qube-app process. The window deadline only
// bounds feedback. It never cancels or retries a potentially running application.
const BUDGET = {readiness: 100, workspace: 30, window: 30};

export class LaunchActivity {
    constructor(record) {
        this.entries = new Map();
        this._record = record;
    }

    receive(sender, [target, id, name, phase, vm, wmClass, exit], now) {
        let item = this.entries.get(sender);
        if (phase === 'readiness') {
            if (item || this.entries.size >= 32 ||
                !/^[A-Za-z][A-Za-z0-9_-]{0,30}$/u.test(target) ||
                !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$/u.test(id))
                return false;
            // Desktop names are guest-supplied display text, never VM identity or markup.
            const label = name.slice(0, 160)
                .replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/gu, ' ').trim() || id;
            item = {sender, target, id, label, started: now};
            this.entries.set(sender, item);
        } else if (!item || item.target !== target || item.id !== id || item.failure) {
            return false;
        } else if (phase === 'workspace' && item.phase === 'readiness') {
            // The VM session is ready, but placement can still fail.
        } else if (phase === 'window' && item.phase === 'workspace' &&
            /^[a-f0-9-]{36}$/u.test(vm) && wmClass.startsWith(`${target}:`) && wmClass.length <= 4140) {
            item.vm = vm;
            item.wmClass = wmClass;
        } else if (phase === 'failed' && exit > 0 && exit <= 255) {
            const reason = {readiness: 'VM session did not become ready',
                workspace: 'Workspace preparation failed', window: 'Application request failed'};
            this._fail(item, now, `${reason[item.phase]} (exit ${exit})`, `failed exit=${exit}`);
            return true;
        } else {
            return false;
        }
        item.phase = phase;
        item.deadline = now + BUDGET[phase];
        this._record(item, phase);
        return true;
    }

    _fail(item, now, detail, event) {
        item.failure = detail;
        item.ended = now;
        this._record(item, `${event} during=${item.phase}`);
    }

    expire(now) {
        for (const item of this.entries.values()) {
            if (item.failure || now < item.deadline)
                continue;
            const reason = {readiness: 'No VM readiness update', workspace: 'No workspace response',
                window: 'No matching window appeared. The app may still be running.'};
            this._fail(item, now, reason[item.phase], 'timeout');
        }
    }

    // Placement supplies the verified VM. A title, class or VM name alone cannot confirm a launch.
    confirm(owner, classes) {
        for (const [sender, item] of this.entries) {
            if (item.failure || item.phase !== 'window' || item.vm !== owner.key ||
                item.target !== owner.name || !classes.includes(item.wmClass))
                continue;
            this._record(item, 'visible');
            this.entries.delete(sender);
            return true;
        }
        return false;
    }
}
