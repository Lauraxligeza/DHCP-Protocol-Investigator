const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined)
    n.textContent = String(text); if (cls)
    n.className = cls; return n; };
const format = (v) => v === null || v === undefined ? '—' : Array.isArray(v) ? v.map(format).join(', ') || '—' : typeof v === 'object' ? JSON.stringify(v) : String(v);
const mac = (m) => m.map(x => x.toString(16).padStart(2, '0')).join(':');
const msg = (p) => typeof p.message_type === 'string' ? p.message_type : `Unknown ${p.message_type.Unknown}`;
const number = (n) => new Intl.NumberFormat().format(n ?? 0);
const ms = (n) => typeof n === 'number' ? `${number(n)} ms` : '—';
const label = (v) => v.replaceAll('_', ' ').replace(/^./, x => x.toUpperCase());
const views = ['Packet inspector', 'Transactions', 'Lease windows', 'Findings', 'Pool & churn', 'Relay & options', 'Overview'];
let data = null, view = 'Packet inspector', busy = false, selected = 0, replayIndex = 0, filter = '', page = 0;
let playTimer;
const content = $('content');
function panel(title, description) { const p = el('section', undefined, 'panel'); p.append(el('h3', title)); if (description)
    p.append(el('p', description, 'muted')); content.append(p); return p; }
function table(parent, headers, rows) { if (!rows.length) {
    parent.append(el('p', 'No observations available.', 'muted'));
    return;
} const wrap = el('div', undefined, 'table-wrap'), t = el('table'), thead = el('thead'), hr = el('tr'); headers.forEach(h => hr.append(el('th', h))); thead.append(hr); t.append(thead); const body = el('tbody'); rows.forEach(row => { const tr = el('tr'); row.forEach(v => tr.append(el('td', format(v)))); body.append(tr); }); t.append(body); wrap.append(t); parent.append(wrap); }
function recordTable(p, records, keys) { table(p, keys.map(label), records.map(r => keys.map(k => r[k]))); }
function countTable(p, record) { table(p, ['Metric', 'Value'], Object.entries(record).map(([k, v]) => [label(k), v])); }
function button(text, fn) { const b = el('button', text); b.addEventListener('click', fn); return b; }
function stopReplay() { if (playTimer !== undefined) {
    clearInterval(playTimer);
    playTimer = undefined;
} }
function setView(v) { stopReplay(); view = v; page = 0; filter = ''; render(); }
function renderNav() { $('nav').replaceChildren(); views.forEach(v => { const b = button(v, () => setView(v)); if (v === view) {
    b.classList.add('active');
    b.setAttribute('aria-current', 'page');
} $('nav').append(b); }); }
function render() {
    renderNav();
    if (!data)
        return;
    const d = data, e = d.evidence;
    content.replaceChildren();
    $('heading').textContent = view;
    $('source').textContent = d.source === 'synthetic_demo' ? 'SYNTHETIC DEMO · NOT LIVE TRAFFIC' : d.source === 'imported_pcap' ? 'IMPORTED PCAP · OBSERVED TRAFFIC' : 'IMPORTED REPORT · OBSERVATIONS';
    $('subtitle').textContent = `${number(d.normalization.normalized_count)} normalized DHCP packets · ${number(d.arp_observations.length)} ARP observations · ${ms(e.duration_ms)} observation span`;
    $('metrics').replaceChildren();
    for (const [name, value] of [['DHCP packets', d.statistics.total_packets], ['Transactions', d.statistics.total_transactions], ['ACK outcomes', d.statistics.acknowledged], ['Evidence findings', Object.values(e.finding_counts).reduce((a, b) => a + b, 0)]]) {
        const card = el('div', undefined, 'metric');
        card.append(el('div', name, 'label'), el('div', number(value), 'value'));
        $('metrics').append(card);
    }
    if (view === 'Packet inspector') {
        renderPacketInspector(d);
    }
    else if (view === 'Overview') {
        countTable(panel('Transaction summary', 'Rust groups observations by transaction ID and client MAC.'), d.statistics);
        countTable(panel('Capture quality', 'Collector overflow is not a measurement of kernel packet loss.'), { normalized: d.normalization.normalized_count, rejected: d.normalization.rejected_count, collector_overflow: d.dropped_count, ...(d.capture_metadata ?? {}) });
        recordTable(panel('Address conflict probing', 'ARP requests observed between discovery and offer support a conflict-check hypothesis, not proof of causation.'), e.address_probe_context, ['offered_ip', 'server_ip', 'discover_offer_ms', 'arp_requests_observed']);
        const p = panel('Interpretation limits');
        e.limitations.forEach(x => p.append(el('p', x, 'muted')));
    }
    else if (view === 'Transactions') {
        const p = panel('Transaction explorer', 'Select a transaction to inspect its observed DORA sequence.');
        const bar = el('div', undefined, 'toolbar'), search = el('input');
        search.placeholder = 'Filter XID, MAC, IP or outcome';
        search.value = filter;
        search.setAttribute('aria-label', 'Filter transactions');
        bar.append(search);
        p.append(bar);
        const body = el('div');
        p.append(body);
        const detail = panel('Selected transaction');
        const split = el('div', undefined, 'split-view');
        content.append(split);
        split.append(p, detail);
        const drawDetail = () => { detail.replaceChildren(el('h3', 'Selected transaction')); const t = d.transactions[selected]; if (!t) {
            detail.append(el('p', 'No transactions available.', 'muted'));
            return;
        } detail.append(el('p', `XID ${t.key.xid} · ${mac(t.key.client_mac)} · ${t.outcome}`, 'mono')); const packets = d.packets.filter(x => x.xid === t.key.xid && mac(x.client_mac) === mac(t.key.client_mac)).sort((a, b) => a.timestamp_ms - b.timestamp_ms); const flow = el('div', undefined, 'flow'); ['Discover', 'Offer', 'Request', 'Ack'].forEach(m => { const matches = packets.filter(x => msg(x) === m), s = el('div', undefined, 'step' + (matches.length ? ' seen' : '')); s.append(el('strong', m.toUpperCase()), el('div', matches.length ? `${matches.length} observed` : 'Not observed'), el('small', matches.length ? `+${ms(matches[0].timestamp_ms - packets[0].timestamp_ms)}` : 'Capture may be incomplete')); flow.append(s); }); detail.append(flow); countTable(detail, { outcome: t.outcome, ordered_DORA: t.ordered_dora_sequence, duration: ms(t.duration_ms), discover_to_offer: ms(t.discover_offer_latency_ms), request_to_ack: ms(t.request_ack_latency_ms), offered_ips: t.offered_ips, requested_ips: t.requested_ips, acknowledged_ips: t.acknowledged_ips, servers: t.responding_servers, findings: t.findings }); };
        const draw = () => { body.replaceChildren(); const results = d.transactions.map((t, i) => ({ t, i })).filter(({ t }) => [t.key.xid, mac(t.key.client_mac), t.outcome, ...t.acknowledged_ips, ...t.requested_ips, ...t.offered_ips].join(' ').toLowerCase().includes(filter.toLowerCase())); const max = Math.max(0, Math.ceil(results.length / 50) - 1); page = Math.min(page, max); const wrap = el('div', undefined, 'table-wrap'), t = el('table'), head = el('thead'), r = el('tr'); ['Inspect', 'XID', 'Client MAC', 'Outcome', 'Packets', 'Duration'].forEach(h => r.append(el('th', h))); head.append(r); t.append(head); const tbody = el('tbody'); results.slice(page * 50, page * 50 + 50).forEach(({ t: tx, i }) => { const row = el('tr'), cell = el('td'); cell.append(button('Open', () => { selected = i; drawDetail(); })); row.append(cell); [tx.key.xid, mac(tx.key.client_mac), tx.outcome, tx.packet_count, ms(tx.duration_ms)].forEach(x => row.append(el('td', x))); tbody.append(row); }); t.append(tbody); wrap.append(t); body.append(wrap); const b = el('div', undefined, 'toolbar'); b.append(button('Previous', () => { page = Math.max(0, page - 1); draw(); }), el('span', `${results.length} matches · Page ${page + 1}/${max + 1}`, 'muted'), button('Next', () => { page = Math.min(max, page + 1); draw(); })); body.append(b); };
        search.addEventListener('input', () => { filter = search.value; page = 0; draw(); });
        draw();
        drawDetail();
    }
    else if (view === 'Lease windows') {
        const p = panel('ACK-derived lease history', 'These are inferred lease windows, not the DHCP server lease database.');
        pagedRecords(p, e.lease_history, ['ip', 'client_mac', 'server_id', 'scope', 'lease_seconds', 'state', 'request_observed']);
    }
    else if (view === 'Findings') {
        const p = panel('Cross-transaction evidence', `${e.findings_omitted} additional findings omitted by the display limit.`);
        countTable(p, e.finding_counts);
        if (!e.findings.length)
            p.append(el('p', 'No findings in the available evidence. This does not establish a healthy network.', 'muted'));
        for (const f of e.findings) {
            const n = el('article', undefined, 'finding');
            n.append(el('strong', label(String(f.kind)), 'warning'), el('p', f.detail), el('p', `${format(f.ip)} · ${format(f.scope)} · ${format(f.client_mac)} / ${format(f.other_mac)}`, 'mono muted'));
            p.append(n);
        }
    }
    else if (view === 'Pool & churn') {
        const p = panel('Observed pool coverage', 'Supply a pool range before analysis. Coverage is not server occupancy or proof of exhaustion.');
        if (!e.pool_observations.length)
            p.append(el('p', 'No pool range or scope observations supplied.', 'muted'));
        for (const r of e.pool_observations) {
            p.append(el('h3', r.scope), el('p', `${r.start} – ${r.end} · ${r.observed_active_ips}/${r.capacity} observed active IPs · peak ${r.peak_coverage_pct}%`, 'muted'));
            const meter = el('progress', undefined, 'meter');
            meter.max = 100;
            meter.value = Number(r.observed_coverage_pct);
            p.append(meter);
        }
        countTable(panel('Observed churn and lease events'), e.counts);
    }
    else if (view === 'Relay & options') {
        recordTable(panel('Relay evidence', 'Observed giaddr, hops, VLAN tags and option 82 indicators; not a reconstructed topology.'), e.relay_observations, ['scope', 'giaddr', 'packet_count', 'option82_packets', 'max_hops_observed', 'servers', 'clients']);
        countTable(panel('Request classification'), e.request_kinds);
        pagedRecords(panel('ACK configuration evidence', 'Options observed in ACKs do not establish actual reachability or DNS resolution.'), e.ack_options, ['ip', 'client_mac', 'subnet_mask', 'routers', 'dns_servers']);
    }
}
function renderPacketInspector(d) {
    const events = [...d.packets.map((p, i) => ({ t: p.timestamp_ms, i: p.capture_index ?? i, kind: msg(p), family: 'DHCP', from: p.source_ip, to: p.destination_ip, raw: p })), ...d.arp_observations.map((p, i) => ({ t: p.timestamp_ms, i: p.capture_index ?? i, kind: p.operation === 1 ? 'ARP request' : p.operation === 2 ? 'ARP reply' : `ARP op ${p.operation}`, family: 'ARP', from: p.sender_ip, to: p.target_ip, raw: p }))].sort((a, b) => a.t - b.t || a.i - b.i).map((e, index) => ({ ...e, index }));
    if (!events.length) {
        panel('Packet inspector').append(el('p', 'No normalized packet observations available.', 'muted'));
        return;
    }
    replayIndex = Math.min(replayIndex, events.length - 1);
    const shell = el('section', undefined, 'packet-shell'), tools = el('div', undefined, 'packet-toolbar'), search = el('input');
    search.placeholder = 'Filter by message, IP, MAC or XID';
    search.setAttribute('aria-label', 'Filter packet observations');
    const select = el('select');
    select.setAttribute('aria-label', 'Protocol filter');
    for (const v of ['All protocols', 'DHCP', 'ARP']) {
        const opt = el('option', v);
        opt.value = v;
        select.append(opt);
    }
    const clear = button('Clear', () => { search.value = ''; select.value = 'All protocols'; refresh(); });
    tools.append(el('span', 'FILTER', 'replay-label'), search, select, clear);
    const tableWrap = el('div', undefined, 'packet-table'), tableNode = el('table'), head = el('thead'), header = el('tr');
    for (const h of ['No.', 'Relative time', 'Source', 'Destination', 'Protocol', 'Message', 'XID / target'])
        header.append(el('th', h));
    head.append(header);
    const tbody = el('tbody');
    tableNode.append(head, tbody);
    tableWrap.append(tableNode);
    const pager = el('div', undefined, 'packet-pager'), counter = el('span'), pagerButtons = el('div');
    let offset = 0;
    const size = 100;
    let visible = events;
    const prevPage = button('‹ Page', () => { stopReplay(); offset = Math.max(0, offset - 1); drawRows(); }), nextPage = button('Page ›', () => { stopReplay(); offset = Math.min(Math.max(0, Math.ceil(visible.length / size) - 1), offset + 1); drawRows(); });
    pagerButtons.append(prevPage, nextPage);
    pager.append(counter, pagerButtons);
    const grid = el('div', undefined, 'inspect-grid'), left = el('section', undefined, 'inspect-pane'), right = el('section', undefined, 'inspect-pane'), leftTitle = el('div', undefined, 'pane-title'), rightTitle = el('div', 'DECODED OBSERVATION / JSON', 'pane-title'), fields = el('div', undefined, 'pane-body'), rawBody = el('div', undefined, 'pane-body'), exchange = el('div', undefined, 'exchange'), raw = el('pre');
    rawBody.append(exchange, el('div', 'NORMALIZED FIELDS · NOT RAW FRAME BYTES', 'raw-label'), raw);
    left.append(leftTitle, fields);
    right.append(rightTitle, rawBody);
    grid.append(left, right);
    const replay = el('div', undefined, 'replay-strip'), slider = el('input');
    slider.type = 'range';
    slider.min = '0';
    slider.setAttribute('aria-label', 'Replay observation position');
    const position = el('span', undefined, 'replay-label');
    const selectEvent = (index) => { replayIndex = index; const location = visible.findIndex(e => e.index === index); if (location >= 0) {
        offset = Math.floor(location / size);
    } drawRows(); drawDetails(); };
    const move = (delta) => { stopReplay(); if (!visible.length)
        return; const i = visible.findIndex(e => e.index === replayIndex); selectEvent(visible[Math.max(0, Math.min(visible.length - 1, i + delta))].index); };
    const back = button('‹ Prev', () => move(-1)), forward = button('Next ›', () => move(1)), play = button('▶ Replay', () => { stopReplay(); if (!visible.length)
        return; if (replayIndex === visible[visible.length - 1].index)
        selectEvent(visible[0].index); playTimer = window.setInterval(() => { const i = visible.findIndex(e => e.index === replayIndex); if (i < 0 || i >= visible.length - 1) {
        stopReplay();
        return;
    } selectEvent(visible[i + 1].index); }, 550); }), pause = button('Ⅱ Pause', stopReplay);
    slider.addEventListener('input', () => { stopReplay(); const event = visible[Number(slider.value)]; if (event)
        selectEvent(event.index); });
    replay.append(el('span', 'REPLAY / 550 MS PER EVENT', 'replay-label'), back, forward, play, pause, slider, position);
    shell.append(tools, tableWrap, pager, grid, replay);
    content.append(shell);
    content.append(el('p', 'Replay illustrates imported observations at a fixed pace, not original network timing. Equal timestamps may not determine order. Relative times use the first retained observation.', 'muted small'));
    function drawRows() { tbody.replaceChildren(); const rows = visible.slice(offset * size, (offset + 1) * size); for (const e of rows) {
        const row = el('tr'), cell = el('td');
        const open = button(String(e.index + 1), () => { stopReplay(); selectEvent(e.index); });
        open.setAttribute('aria-label', `Inspect observation ${e.index + 1}, ${e.kind}`);
        if (e.index === replayIndex) {
            row.classList.add('selected');
            open.setAttribute('aria-current', 'true');
        }
        cell.append(open);
        row.append(cell);
        [`${((e.t - events[0].t) / 1000).toFixed(3)} s`, e.from, e.to, e.family].forEach(v => row.append(el('td', v)));
        const chip = el('td'), kind = e.family === 'ARP' ? 'arp' : e.kind.toLowerCase();
        chip.append(el('span', e.kind.toUpperCase(), `protocol ${['discover', 'offer', 'request', 'ack', 'nak', 'decline', 'arp'].includes(kind) ? kind : 'unknown'}`));
        row.append(chip, el('td', 'xid' in e.raw ? `0x${e.raw.xid.toString(16).padStart(8, '0')}` : e.raw.target_ip));
        row.addEventListener('click', ev => { if (ev.target === open)
            return; stopReplay(); selectEvent(e.index); });
        tbody.append(row);
    } counter.textContent = `${visible.length} / ${events.length} observations · ${offset + 1}/${Math.max(1, Math.ceil(visible.length / size))}`; prevPage.disabled = offset === 0; nextPage.disabled = (offset + 1) * size >= visible.length; }
    function section(title, values, opened = true) { const details = el('details'); details.open = opened; details.append(el('summary', title)); const list = el('dl'); for (const [k, v] of values) {
        list.append(el('dt', k), el('dd', format(v)));
    } details.append(list); fields.append(details); }
    function drawDetails() { fields.replaceChildren(); exchange.replaceChildren(); const e = visible.find(x => x.index === replayIndex); slider.max = String(Math.max(0, visible.length - 1)); slider.disabled = !visible.length; [back, forward, play, pause].forEach(b => b.disabled = !visible.length); if (!e) {
        leftTitle.textContent = 'OBSERVATION DETAILS';
        fields.append(el('p', 'No matching observations.', 'muted'));
        raw.textContent = '';
        position.textContent = '0 / 0';
        return;
    } slider.value = String(visible.indexOf(e)); position.textContent = `${visible.indexOf(e) + 1} / ${visible.length}`; leftTitle.textContent = `DECODED FIELDS / #${String(e.index + 1).padStart(4, '0')}`; section('▸ Observation metadata', [['Timestamp (ms)', e.t], ['Relative time', ms(e.t - events[0].t)], ['Capture index', e.raw.capture_index]]); if ('xid' in e.raw) {
        const p = e.raw;
        section('▸ IPv4 / DHCP endpoints', [['Source', p.source_ip], ['Destination', p.destination_ip], ['Protocol', 'DHCPv4']]);
        section('▸ BOOTP / DHCP fields', [['Message', e.kind], ['Transaction ID', `0x${p.xid.toString(16).padStart(8, '0')}`], ['Client MAC', mac(p.client_mac)], ['Client IP', p.ciaddr], ['Your IP', p.yiaddr], ['Requested IP', p.requested_ip], ['Server identifier', p.server_id], ['Lease (seconds)', p.lease_time]]);
        const keys = new Set(['timestamp_ms', 'capture_index', 'source_ip', 'destination_ip', 'message_type', 'xid', 'client_mac', 'ciaddr', 'yiaddr', 'requested_ip', 'server_id', 'lease_time']);
        const extra = Object.entries(p).filter(([k]) => !keys.has(k));
        if (extra.length)
            section('▸ Additional normalized fields', extra, false);
    }
    else {
        section('▸ Address Resolution Protocol', [['Operation', e.kind], ['Sender IP', e.raw.sender_ip], ['Sender MAC', mac(e.raw.sender_mac)], ['Target IP', e.raw.target_ip]]);
    } for (const [name, value] of [['SOURCE', e.from], ['DESTINATION', e.to]]) {
        const box = el('div');
        box.append(el('small', name), el('strong', value));
        if (name === 'DESTINATION')
            exchange.append(el('span', '→'));
        exchange.append(box);
    } raw.textContent = JSON.stringify(e.raw, null, 2); }
    function refresh() { stopReplay(); const q = search.value.trim().toLowerCase(); visible = events.filter(e => (select.value === 'All protocols' || select.value === e.family) && [e.kind, e.family, e.from, e.to, JSON.stringify(e.raw), 'xid' in e.raw ? `${mac(e.raw.client_mac)} 0x${e.raw.xid.toString(16)}` : mac(e.raw.sender_mac)].join(' ').toLowerCase().includes(q)); offset = 0; if (!visible.some(e => e.index === replayIndex) && visible.length)
        replayIndex = visible[0].index;
    else {
        const index = visible.findIndex(e => e.index === replayIndex);
        if (index >= 0)
            offset = Math.floor(index / size);
    } drawRows(); drawDetails(); }
    search.addEventListener('input', refresh);
    select.addEventListener('change', refresh);
    refresh();
}
function pagedRecords(p, rows, keys) { let index = 0; const controls = el('div', undefined, 'toolbar'), body = el('div'), counter = el('span', undefined, 'muted'); const draw = () => { body.replaceChildren(); recordTable(body, rows.slice(index * 50, index * 50 + 50), keys); counter.textContent = `${rows.length} records · Page ${index + 1}/${Math.max(1, Math.ceil(rows.length / 50))}`; }; controls.append(button('Previous', () => { index = Math.max(0, index - 1); draw(); }), counter, button('Next', () => { index = Math.min(Math.max(0, Math.ceil(rows.length / 50) - 1), index + 1); draw(); })); p.append(controls, body); draw(); }
function status(s, error = false) { $('status').textContent = s; $('status').className = error ? 'warning' : 'muted'; }
async function analyze(demo) { if (busy)
    return; const file = $('file').files?.[0]; if (!demo && !file) {
    status('Select a JSON report or classic PCAP first.', true);
    return;
} if (file && !demo && file.size > 16 * 1024 * 1024) {
    status('Input exceeds 16 MiB.', true);
    return;
} const start = $('pool-start').value.trim(), end = $('pool-end').value.trim(); if (Boolean(start) !== Boolean(end)) {
    status('Enter both pool addresses or leave both empty.', true);
    return;
} const query = new URLSearchParams(); if (start) {
    query.set('pool_start', start);
    query.set('pool_end', end);
} const mode = demo ? 'demo' : file.name.toLowerCase().endsWith('.json') ? 'report' : 'pcap'; busy = true; stopReplay(); $('import').disabled = true; $('demo').disabled = true; status('Analyzing local evidence…'); try {
    const response = await fetch(`/api/analyze/${mode}?${query}`, { method: 'POST', headers: { 'Content-Type': mode === 'pcap' ? 'application/octet-stream' : 'application/json', 'X-DHCP-Investigator': '1' }, body: demo ? '{}' : file });
    const result = await response.json();
    if (!response.ok)
        throw new Error(typeof result.detail === 'string' ? result.detail : `Analysis failed (${response.status}).`);
    if (result.schema_version !== 1)
        throw new Error('Unsupported analysis schema.');
    data = result;
    selected = 0;
    replayIndex = 0;
    setView('Packet inspector');
    $('export').disabled = false;
    status('Analysis complete. Export only if the capture is safe to share.');
}
catch (error) {
    status(error instanceof Error ? error.message : 'Analysis failed.', true);
}
finally {
    busy = false;
    $('import').disabled = false;
    $('demo').disabled = false;
} }
$('import').addEventListener('click', () => void analyze(false));
$('demo').addEventListener('click', () => void analyze(true));
$('export').addEventListener('click', () => { if (!data)
    return; const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })); const a = document.createElement('a'); a.href = url; a.download = 'dhcp_analysis_report.json'; a.click(); URL.revokeObjectURL(url); });
renderNav();
fetch('/api/health').then(r => r.json()).then(r => { if (!busy && !data)
    status(r.rust_binary_present ? 'Local engine ready.' : 'Rust binary missing. Build it using the README instructions.', !r.rust_binary_present); }).catch(() => status('Local API unavailable.', true));
export {};
