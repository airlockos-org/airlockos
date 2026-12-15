const scenario = process.env.AIRLOCK_JS_SCENARIO;
const snapshot = (phase = 'loading', attention = false) => ({
    schema: 'airlock.startup-panel.v1', boot_id: 'boot-1',
    complete: phase === 'ready', attention, detail: 'Loading applications',
    guests: [{name: 'usr-home', phase, detail: 'Application status'}],
});

if (scenario === 'snapshot_validation') {
    assert.equal(parseSnapshot(snapshot()).complete, false);
    assert.equal(parseSnapshot(snapshot('ready')).complete, true);
    for (const malformed of [
        {...snapshot(), complete: true},
        {...snapshot(), attention: 'false'},
        {...snapshot(), guests: [snapshot().guests[0], snapshot().guests[0]]},
        {...snapshot(), guests: [{name: 'usr-home\nother-vm', phase: 'ready', detail: ''}]},
        {...snapshot(), guests: [{name: 'usr-home', phase: 'unknown', detail: ''}]},
        {...snapshot(), detail: 'x'.repeat(513)},
    ])
        assert.throws(() => parseSnapshot(malformed));
    assert.equal(elapsedText(317), '5m 17s elapsed');
    assert.equal(elapsedText(-1), '0s elapsed');
} else {
    const extension = new StartupProgressExtension();
    extension.enable();
    assert.equal(extension._spinner.playing, true);
    assert.equal(extension._label.text, 'Starting Airlock');
    assert.equal(reads.length, 1);
    if (scenario === 'wait_for_application_publication') {
        reply(0, snapshot('starting'));
        tick();
        reply(1, snapshot());
        assert.equal(extension._button.visible, true);
        assert.equal(extension._spinner.playing, true);
        assert.equal(extension._rows.items.length, 1);
        tick();
        reply(2, snapshot('ready'));
        assert.equal(extension._spinner.playing, false);
        assert.equal(extension._label.text, 'Ready');
        tick();
        assert.equal(extension._button.visible, false);
        assert.equal(timers.size, 0);
        assert.equal(reads.length, 3);
    } else if (scenario === 'lost_status_retains_guests') {
        reply(0, snapshot());
        const rows = extension._rows.items;
        tick();
        const stderr = 'qrexec deadline exceeded\n' + 'x'.repeat(2048);
        reply(1, null, false, stderr);
        assert.match(warnings[0], /exit 1: qrexec deadline exceeded/u);
        assert.ok(warnings[0].length < 1100, 'journal errors are bounded');
        assert.ok(!warnings[0].includes('\n'), 'reader output stays on one journal line');
        assert.equal(extension._rows.items, rows);
        assert.equal(extension._button.visible, true);
        assert.equal(extension._spinner.playing, true);
        assert.equal(extension._label.text, 'Startup status unavailable');
        assert.equal(extension._warning.visible, true);
        assert.match(extension._summary.label.text, /unavailable.*retrying/u);
        tick();
        reply(2, null, false, stderr);
        assert.equal(warnings.length, 1, 'identical retries do not flood the journal');
        tick();
        reply(3, {...snapshot(), complete: true});
        assert.equal(extension._button.visible, true, 'malformed completion cannot hide startup');
        assert.equal(warnings.length, 2, 'a different failure is logged');
        tick();
        reply(4, snapshot());
        tick();
        reply(5, null, false, stderr);
        assert.equal(warnings.length, 3, 'a failure after recovery is logged again');
    } else if (scenario === 'failures_remain_visible') {
        reply(0, snapshot('failed', true));
        assert.equal(extension._button.visible, true);
        assert.equal(extension._warning.visible, true);
        assert.equal(extension._spinner.playing, false);
        tick();
        reply(1, snapshot('ready'));
        assert.equal(extension._label.text, 'Ready');
    } else if (scenario === 'disable_rejects_stale_callbacks') {
        const firstButton = extension._button;
        extension.disable();
        assert.equal(firstButton.destroyed, true);
        assert.equal(reads[0].cancellable.cancelled, true);
        assert.equal(timers.size, 0);
        extension.enable();
        reply(0, null, true);
        assert.equal(warnings.length, 0, 'cancelled callbacks from an old generation stay quiet');
        assert.equal(extension._button.visible, true);
        assert.equal(timers.size, 0);
        reply(1, snapshot());
        assert.equal(timers.size, 1);
    } else if (scenario === 'application_launches') {
        const owner = {key: 'a8c14e6d-05c6-412a-952d-28f41c910aca', name: 'usr-assistant'};
        const wmClass = 'usr-assistant:org.airlockos.Tailscale';
        const send = (sender, phase, exit = 0) => progress(null, sender, '', '', '', {
            get_type_string: () => '(ssssssu)',
            deep_unpack: () => [owner.name, 'airlock-tailscale', 'Connect Tailscale',
                phase, owner.key, wmClass, exit],
        });
        reply(0, snapshot('starting'));
        tick();
        reply(1, snapshot('ready'));
        send(':1.1', 'readiness');
        assert.equal(extension._label.text, 'Waiting for usr-assistant');
        const finishBoot = timers.get(extension._timer);
        timers.delete(extension._timer);
        finishBoot();
        assert.equal(extension._button.visible, true);
        assert.equal(extension._spinner.playing, true);
        assert.equal(extension._boot.actor.visible, false);
        send(':1.1', 'workspace');
        send(':1.1', 'window');
        assert.equal(extension._label.text, 'Opening “Connect Tailscale”');
        send(':1.2', 'readiness');
        assert.equal(extension._label.text, 'Opening 2 applications');
        assert.equal(extension._button.observeWindow({...owner, key: 'other'}, [wmClass]), false);
        assert.equal(extension._button.observeWindow(owner, ['usr-assistant:org.gnome.Console']), false);
        assert.equal(extension._button.observeWindow(owner, [null, wmClass]), true);
        send(':1.1', 'failed', 42);
        assert.equal(extension._warning.visible, false, 'late exit cannot recreate a launch');
        send(':1.2', 'failed', 124);
        assert.equal(extension._spinner.playing, false);
        assert.match(extension._button.accessible_name, /VM session.*exit 124/u);
        assert.equal(timers.size, 0);
        extension._apps.items.at(-1).activate();
        assert.equal(extension._button.visible, false);
        send(':1.3', 'readiness');
        send(':1.3', 'workspace');
        send(':1.3', 'window');
        tick();
        assert.match(extension._apps.items[0].children[0].children[1].text, /Waiting for a window · 5s elapsed/u);
        monotonic += 30_000_000;
        tick();
        assert.equal(extension._warning.visible, true);
        assert.match(extension._button.accessible_name, /No matching window/u);
        assert.ok(events.some(line => line.includes('stage=timeout during=window')));
        assert.ok(events.some(line => line.includes('stage=visible')));
        assert.ok(events.every(line => !line.includes('Connect Tailscale')));
        assert.equal(timers.size, 0);
        assert.equal(reads.length, 2);
        send(':1.4', 'readiness');
        assert.equal(extension._spinner.playing, true);
    } else if (scenario === 'already_complete_stops_polling') {
        reply(0, snapshot('ready'));
        assert.equal(extension._button.visible, false);
        assert.equal(timers.size, 0);
    } else {
        throw new Error(`Unknown startup scenario ${scenario}`);
    }
    extension.disable();
    assert.equal(progress, null);
    assert.equal(timers.size, 0);
}
