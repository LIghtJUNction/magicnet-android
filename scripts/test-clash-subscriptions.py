#!/usr/bin/env python3
"""Subscription conversion contracts; --converter executes the packaged revision.

Fixtures use reserved .invalid hosts and fake credentials. No provider is contacted.
The optional converter binary is built by the network evidence workflow, not mocked.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--converter', type=Path)
parser.add_argument('--shell', default='bash')
args, remaining = parser.parse_known_args()
CONVERTER = args.converter.resolve() if args.converter else None
if CONVERTER and not os.access(CONVERTER, os.X_OK):
    parser.error('converter must be an executable file')

NESTED = '''defaults: &defaults
  type: trojan
  port: 443
  password: fixture-password
proxies: # exported by a provider
  - <<: *defaults
    name: nested-tls
    server: tls.example.invalid
    sni: example.invalid
    alpn:
      - h2
      - http/1.1
  - name: websocket
    type: vmess
    server: ws.example.invalid
    port: 443
    uuid: 00000000-0000-4000-8000-000000000111
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    ws-opts:
      path: /tunnel
      headers:
        Host: ws.example.invalid
proxy-groups:
  - name: not-a-node
    type: select
    proxies:
      - nested-tls
      - websocket
'''
FLOW = 'proxies: [{name: flow, type: trojan, server: flow.example.invalid, port: 443, password: fixture}]\n'
LINK = 'trojan://fixture-password@link.example.invalid:443#sharing\n'


class SubscriptionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='magicnet-clash-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        # Release checks run after Android tools have populated the source bin
        # directory. Keep host conversion checks on host jq and real libraries.
        module = self.root / 'module'
        module.mkdir()
        (module / 'lib').symlink_to(ROOT / 'src/MagicNet/lib', target_is_directory=True)
        shutil.copytree(ROOT / 'src/MagicNet/.config', module / '.config')
        self.prefix = f'''set -eu
MODDIR={shlex.quote(str(module))}
. "$MODDIR/lib/magicnet_singbox_subscribe.sh"
magicnet_singbox_subscription_filter_file() {{ printf '/dev/null\\n'; }}
'''

    def file(self, name, text):
        path = self.root / name
        path.write_text(text)
        return path

    def shell(self, code, success=True):
        cp = subprocess.run([args.shell, '-c', self.prefix + code], text=True, capture_output=True, timeout=45)
        if success:
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        else:
            self.assertNotEqual(cp.returncode, 0)
        return cp

    def test_legacy_ss_batch_keeps_credentials_fragment_and_other_rows(self):
        auth = b'aes-256-gcm:p@ss:word'
        body = base64.b64encode(auth + b'@example.invalid:443').decode().rstrip('=')
        encoded = base64.urlsafe_b64encode(auth).decode().rstrip('=')
        other = ['ss://broken#x', 'ss://other@host:443#tag', 'vmess://opaque']
        source = self.file('legacy', '\n'.join([f'ss://{body}#A%20B'] + other))
        dest = self.root / 'normalized'
        self.shell(f'magicnet_singbox_normalize_legacy_ss {source} {dest}')
        self.assertEqual(dest.read_text().splitlines(),
                         [f'ss://{encoded}@example.invalid:443#A%20B'] + other)

    def test_nested_lists_anchors_comments_and_bom_are_two_nodes(self):
        for name, text in [('plain', NESTED), ('bom', '\ufeff' + NESTED.replace('\n', '\r\n'))]:
            source = self.file(name, text)
            nodes = self.root / (name + '-nodes')
            cp = self.shell(f'magicnet_singbox_source_is_clash {source}\nmagicnet_singbox_extract_clash_nodes {source} {nodes}')
            self.assertEqual(cp.stdout.strip(), '2')
            self.assertEqual(len(list(nodes.glob('node-*.yaml'))), 2)
            self.assertIn('alpn:\n  - h2\n  - http/1.1', (nodes / 'node-1.yaml').read_text())
            self.assertNotIn('not-a-node', (nodes / 'node-2.yaml').read_text())

    def test_flow_style_is_identified_without_pretending_native_support(self):
        source = self.file('flow.yaml', FLOW)
        cp = self.shell(f'magicnet_singbox_source_is_clash {source}\nmagicnet_singbox_extract_clash_nodes {source} {self.root / "nodes"}')
        self.assertEqual(cp.stdout.strip(), '0')

    def test_nested_proxies_outside_root_sequence_are_not_nodes(self):
        for placement in ('before', 'after'):
            for indent in (0, 2, 4):
                with self.subTest(placement=placement, indent=indent):
                    real = 'proxies:\n' + ''.join(
                        ' ' * indent + f'- name: real-{i}\n'
                        + ' ' * (indent + 2) + 'type: trojan\n'
                        for i in range(46)
                    )
                    nested = 'metadata:\n  proxies:\n' + ''.join(
                        f'  - name: not-a-node-{i}\n' for i in range(10)
                    )
                    source = self.file('nested-proxies.yaml',
                                       nested + real if placement == 'before' else real + nested)
                    nodes = self.root / f'nodes-{placement}-{indent}'
                    cp = self.shell(f'magicnet_singbox_extract_clash_nodes {source} {nodes}')
                    self.assertEqual(cp.stdout.strip(), '46')
                    extracted = list(nodes.glob('node-*.yaml'))
                    self.assertEqual(len(extracted), 46)
                    self.assertFalse(any('not-a-node' in node.read_text() for node in extracted))

    def test_nested_proxies_do_not_reject_complete_converter_or_hide_node_loss(self):
        content, expected = self.reality_fixture()
        content += 'metadata:\n  proxies:\n  - not-a-node\n'
        for output, complete in ((expected, True), (expected[:-1], False)):
            with self.subTest(complete=complete):
                nodes, status = self.native_update(content, converter=self.converter_output(output))
                if complete:
                    self.assertIsNotNone(nodes, status)
                    self.assertEqual((self.root / 'native-counts').read_text(), '10 10\n')
                else:
                    self.assertIsNone(nodes, 'converter node loss reached configuration staging')
                    self.assertIn('convert failed incomplete_conversion', status)

    def test_indented_root_mapping_still_extracts_only_real_nodes(self):
        for offset in (2, 4):
            source = self.file(f'root-{offset}.yaml', '# fixture\n%YAML 1.2\n---\n' +
                               ''.join(' ' * offset + line + '\n' for line in NESTED.splitlines()))
            nodes = self.root / f'root-{offset}-nodes'
            cp = self.shell(f'magicnet_singbox_extract_clash_nodes {source} {nodes}')
            self.assertEqual(cp.stdout.strip(), '2')
            self.assertNotIn('not-a-node', (nodes / 'node-2.yaml').read_text())

    def test_multiple_json_sources_do_not_stop_at_the_second_source(self):
        # Only replace the external executable; run the real merge/validation.
        converter = self.file('converter', '#!/bin/sh\nwhile [ "$#" -gt 0 ]; do case "$1" in -singbox) src="$2"; shift;; -o) out="$2"; shift;; esac; shift; done\ncp "$src" "$out"\n')
        converter.chmod(0o700)
        files = [self.file(str(i) + '.json', json.dumps({'outbounds': [{'type': 'trojan', 'tag': f'node-{i}', 'server': f'{i}.invalid', 'server_port': 443, 'password': 'fixture'}]})) for i in range(3)]
        self.convert(files, converter, expected=3)

    def same_name_websocket_sources(self):
        sources = []
        for index in (1, 2):
            server = f'ws-{index}.example.invalid'
            source = self.file(f'provider-{index}.txt',
                f'vless://00000000-0000-4000-8000-000000000111@{server}:443'
                '?type=ws&security=tls&sni=tls.example.invalid'
                '&path=%2Fsubscription&host=cdn.example.invalid#HK\n')
            node = {
                'type': 'vless', 'tag': 'HK', 'server': server, 'server_port': 443,
                'uuid': '00000000-0000-4000-8000-000000000111',
                'tls': {'enabled': True, 'server_name': 'tls.example.invalid'},
                'transport': {'type': 'ws', 'path': '/subscription',
                              'headers': {'Host': 'cdn.example.invalid'}},
            }
            self.file(source.name + '.converted', json.dumps({'outbounds': [node]}))
            sources.append(source)
        return sources

    def check_same_name_websocket_sources(self, sources, converter):
        # Each source works independently. The real native fallback cannot
        # preserve VLESS WS, so a rejected merge must not look successful by
        # silently discarding the transport or the second provider.
        for source in sources:
            self.shell(f'magicnet_singbox_native_share_complete {source}', success=False)
            self.convert([source], converter, expected=1)

        identities = []
        for ordered in (sources, list(reversed(sources))):
            nodes = self.convert(ordered, converter, expected=2)
            self.assertEqual(len(nodes), 2)
            by_server = {node['server']: node for node in nodes.values()}
            self.assertEqual(set(by_server), {'ws-1.example.invalid', 'ws-2.example.invalid'})
            for node in by_server.values():
                self.assertEqual(node['type'], 'vless')
                self.assertEqual(node['server_port'], 443)
                self.assertEqual(node['uuid'], '00000000-0000-4000-8000-000000000111')
                self.assertTrue(node['tls']['enabled'])
                self.assertEqual(node['tls']['server_name'], 'tls.example.invalid')
                self.assertEqual(node['transport'], {
                    'type': 'ws', 'path': '/subscription',
                    'headers': {'Host': 'cdn.example.invalid'},
                })
            identities.append({server: node['tag'] for server, node in by_server.items()})
        self.assertEqual(identities[0], identities[1])

    def test_cross_source_same_names_preserve_converter_required_transports(self):
        sources = self.same_name_websocket_sources()
        converter = self.file('converter', '#!/bin/sh\n'
            'while [ "$#" -gt 0 ]; do case "$1" in -file|-singbox) src="$2"; shift;; '
            '-o) out="$2"; shift;; esac; shift; done\ncp "$src.converted" "$out"\n')
        converter.chmod(0o700)
        self.check_same_name_websocket_sources(sources, converter)

    @unittest.skipUnless(CONVERTER, 'real converter is exercised by the evidence job')
    def test_real_cross_source_same_names_preserve_converter_required_transports(self):
        self.check_same_name_websocket_sources(self.same_name_websocket_sources(), CONVERTER)

    def test_empty_or_invalid_source_cannot_be_hidden_by_another_provider(self):
        converter = self.file('converter', '#!/bin/sh\nwhile [ "$#" -gt 0 ]; do case "$1" in -singbox) src="$2"; shift;; -o) out="$2"; shift;; esac; shift; done\ncp "$src" "$out"\n')
        converter.chmod(0o700)
        valid = self.file('valid.json', json.dumps({'outbounds': [{'type': 'trojan', 'tag': 'valid', 'server': 'ok.invalid', 'server_port': 443, 'password': 'fixture'}]}))
        invalid = self.file('invalid.json', '{"outbounds":[{"type":"direct","tag":"direct"}]}')
        self.convert([valid, invalid], converter, success=False)

    def test_unrelated_references_do_not_block_same_name_nodes(self):
        nodes = [
            {'type': 'trojan', 'tag': 'HK', 'server': host,
             'server_port': 443, 'password': 'fixture'}
            for host in ('a.invalid', 'b.invalid')
        ] + [
            {'type': 'trojan', 'tag': 'JP', 'server': 'jp.invalid',
             'server_port': 443, 'password': 'fixture', 'detour': 'base'},
            {'type': 'trojan', 'tag': 'base', 'server': 'base.invalid',
             'server_port': 443, 'password': 'fixture'},
            {'type': 'selector', 'tag': 'fixture-selector',
             'outbounds': ['base'], 'default': 'base'},
        ]
        source = self.file('references.json', json.dumps(nodes))
        output = self.root / 'references-out.json'
        identities = []
        for ordered in (nodes, [nodes[1], nodes[0], *nodes[2:]]):
            source.write_text(json.dumps(ordered))
            self.shell(f'magicnet_singbox_disambiguate_outbound_tags {source} {output}')
            actual = json.loads(output.read_text())
            identities.append({node['server']: node['tag'] for node in actual if 'server' in node})
            self.assertEqual(len(set(identities[-1].values())), 4)
            self.assertEqual(next(node for node in actual if node['tag'] == 'JP')['detour'], 'base')
            self.assertEqual(next(node for node in actual if node['tag'] == 'fixture-selector'), nodes[-1])
        self.assertEqual(identities[0], identities[1])

    def test_references_to_conflicting_tags_keep_previous_output(self):
        for names, target in ((('HK', 'HK'), 'HK'), (('H\tK', 'H K'), 'H K')):
            for field in ('detour', 'default', 'outbounds'):
                with self.subTest(names=names, field=field):
                    nodes = [
                        {'type': 'trojan', 'tag': name, 'server': host,
                         'server_port': 443, 'password': 'fixture'}
                        for name, host in zip(names, ('a.invalid', 'b.invalid'))
                    ] + [{'type': 'selector', 'tag': 'fixture-selector',
                          field: [target] if field == 'outbounds' else target}]
                    source = self.file('conflicting-references.json', json.dumps(nodes))
                    output = self.file('references-out.json', '[{"previous":true}]\n')
                    before = output.read_bytes()
                    self.shell(f'magicnet_singbox_build_outbounds_file_with_jq {source} {output}', success=False)
                    self.assertEqual(output.read_bytes(), before)

    def test_one_source_cannot_compensate_for_another_sources_lost_nodes(self):
        first = self.file('first.yaml', 'proxies:\n' + ''.join(
            f'  - name: first-{i}\n    type: trojan\n    server: first-{i}.invalid\n'
            '    port: 443\n    password: fixture\n' for i in range(2)
        ))
        converted = [
            {'type': 'trojan', 'tag': 'first-0', 'server': 'first-0.invalid',
             'server_port': 443, 'password': 'fixture'},
            {'type': 'trojan', 'tag': 'second', 'server': 'second.invalid',
             'server_port': 443, 'password': 'fixture'},
        ]
        second = self.file('second.json', json.dumps({'outbounds': [converted[1]]}))
        for source, node in zip((first, second), converted):
            self.file(source.name + '.converted', json.dumps({'outbounds': [node]}))
        converter = self.file('converter', '#!/bin/sh\n'
            'while [ "$#" -gt 0 ]; do case "$1" in -file|-singbox) src="$2"; shift;; '
            '-o) out="$2"; shift;; esac; shift; done\ncp "$src.converted" "$out"\n')
        converter.chmod(0o700)
        output = self.file('out.json', '[{"previous":true}]\n')
        before = output.read_bytes()
        self.convert([first, second], converter, expected=2, success=False)
        self.assertEqual(output.read_bytes(), before)

        complete = [converted[0], {**converted[0], 'tag': 'first-1', 'server': 'first-1.invalid'}]
        self.file(first.name + '.converted', json.dumps({'outbounds': complete}))
        actual = self.convert([first, second], converter, expected=3)
        self.assertEqual({node['server'] for node in actual.values()},
                         {'first-0.invalid', 'first-1.invalid', 'second.invalid'})

    def test_native_unknown_format_can_still_use_converter(self):
        converted = [{'type': 'trojan', 'tag': 'flow', 'server': 'flow.example.invalid',
                      'server_port': 443, 'password': 'fixture'}]
        for content in (FLOW, json.dumps({'outbounds': converted})):
            with self.subTest(content=content):
                source = self.file('opaque-source', content)
                actual = self.convert([source], self.converter_output(converted), expected=1)
                self.assertEqual(actual['flow'], converted[0])

    def test_source_count_read_and_extract_errors_do_not_become_unknown(self):
        source = self.file('count-source.yaml', 'proxies:\n  - name: fixture\n')
        output = self.root / 'count-stage'
        commands = (
            f'magicnet_singbox_count_source_native_nodes {self.root / "missing-source"} {output}',
            'magicnet_singbox_extract_clash_nodes() { return 73; }; '
            f'magicnet_singbox_count_source_native_nodes {source} {output}',
            'magicnet_singbox_count_native_nodes() { return 74; }; '
            f'magicnet_singbox_count_source_native_nodes {source} {output}',
        )
        for command in commands:
            with self.subTest(command=command):
                cp = self.shell(command, success=False)
                self.assertNotIn('unknown', cp.stdout)
                self.assertEqual(list(self.root.glob('count-stage.native.*')), [])

    def test_per_source_bound_allows_duplicate_nodes_and_notice_filtering(self):
        real = {'type': 'trojan', 'tag': 'real', 'server': 'real.invalid',
                'server_port': 443, 'password': 'fixture'}
        notice = {**real, 'tag': '剩余流量：100GB', 'server': 'notice.invalid'}
        content = 'proxies:\n' + ''.join(
            f'  - name: {node["tag"]}\n    type: trojan\n    server: {node["server"]}\n'
            '    port: 443\n    password: fixture\n' for node in (real, real, notice)
        )
        first = self.file('duplicates-a.yaml', content)
        second = self.file('duplicates-b.yaml', content)
        actual = self.convert([first, second], self.converter_output([real, notice]), expected=1)
        self.assertEqual(actual, {'real': real})

    def reality_fixture(self):
        # The source has ten usable nodes plus ten well-formed notice rows.
        # Names and endpoints are synthetic; no provider credentials are used.
        names = [f'reality-{i}' for i in range(10)] + [
            '剩余流量：100GB', '到期：2099-01-01', '入口公告', '客服说明',
            '使用须知', '线路说明', '节点提示', '群组入口', '维护通知', '服务公告',
        ]
        nodes = [
            {'type': 'vless', 'tag': name, 'server': f'192.0.2.{i + 1}',
             'server_port': 443, 'uuid': '00000000-0000-4000-8000-000000000001',
             'flow': 'xtls-rprx-vision',
             'tls': {'enabled': True, 'server_name': 'tls.example.invalid',
                     'utls': {'enabled': True, 'fingerprint': 'chrome'},
                     'reality': {'enabled': True,
                                 'public_key': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                                 'short_id': '0123456789abcdef'}}}
            for i, name in enumerate(names)
        ]
        content = 'proxies:\n' + ''.join(
            f'  - name: {json.dumps(node["tag"], ensure_ascii=False)}\n'
            f'    type: vless\n    server: {node["server"]}\n    port: 443\n'
            f'    uuid: {node["uuid"]}\n    flow: xtls-rprx-vision\n'
            '    tls: true\n    servername: tls.example.invalid\n'
            '    client-fingerprint: chrome\n    reality-opts:\n'
            '      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n'
            '      short-id: 0123456789abcdef\n'
            for node in nodes
        )
        filters = self.file('notice-filters.txt', '\n'.join(names[10:]) + '\n')
        self.prefix += f"magicnet_singbox_subscription_filter_file() {{ printf '%s\\n' {shlex.quote(str(filters))}; }}\n"
        return content, nodes

    def test_json_emitter_across_available_awk_implementations(self):
        commands = []
        requested = os.environ.get('MAGICNET_TEST_AWK')
        if requested:
            commands.append(shlex.split(requested))
        for name in ('awk', 'mawk', 'nawk', 'gawk', 'original-awk', 'busybox', 'toybox'):
            executable = shutil.which(name)
            if executable:
                commands.append([executable] + (['awk'] if name in ('busybox', 'toybox') else []))
        seen = set()
        checked = 0
        cases = [
            ('text', 'quote"slash\\\nline\ttab\r', 'quote"slash\\ line tab '),
            ('csv', ' one, two ,one\n', ['one', 'two', 'one']),
            ('lines', '[US] node\n[US] node\n\nquote"slash\\\n', ['[US] node', 'quote"slash\\']),
        ]
        for command in commands:
            key = (str(Path(command[0]).resolve()), *command[1:])
            if key in seen:
                continue
            seen.add(key)
            probe = subprocess.run([*command, 'BEGIN { exit 0 }'], capture_output=True, timeout=10)
            if probe.returncode:
                if requested and command == shlex.split(requested):
                    self.fail('requested awk command is unavailable: ' + shlex.join(command))
                continue
            checked += 1
            directory = self.root / f'awk-{checked}'
            directory.mkdir()
            wrapper = directory / 'awk'
            wrapper.write_text('#!/bin/sh\nexec ' + shlex.join(command) + ' "$@"\n')
            wrapper.chmod(0o700)
            for mode, value, expected in cases:
                with self.subTest(awk=command, mode=mode):
                    cp = self.shell(f'PATH={shlex.quote(str(directory))}:$PATH\n'
                                    f'magicnet_json_emit {mode} {shlex.quote(value)}')
                    actual = json.loads('"' + cp.stdout + '"') if mode == 'text' else json.loads(cp.stdout)
                    self.assertEqual(actual, expected)
        self.assertGreater(checked, 0)

    def test_invalid_converted_proxy_cannot_hide_behind_a_valid_peer(self):
        valid = {'type': 'vmess', 'tag': 'valid', 'server': 'vmess.example.invalid',
                 'server_port': 443, 'uuid': '00000000-0000-4000-8000-000000000001'}
        ss = {'type': 'shadowsocks', 'tag': 'legacy-ss', 'server': 'ss.example.invalid',
              'server_port': 443, 'method': 'aes-256-gcm', 'password': 'fixture-password'}
        for invalid in ({**ss, 'server_port': 0},
                        {**ss, 'method': ''},
                        {**ss, 'password': ''}):
            with self.subTest(invalid=invalid):
                # JSON has no native-parser lower bound. A valid peer must not
                # turn a malformed generated proxy into a successful import.
                source = self.file('invalid-converted.json', json.dumps({'outbounds': [valid, invalid]}))
                output = self.file('out.json', '[{"previous":true}]\n')
                previous = output.read_bytes()
                self.convert([source], self.converter_output([valid, invalid]), expected=1, success=False)
                self.assertEqual(output.read_bytes(), previous)
        with_non_nodes = [valid, ss, {'type': 'direct', 'tag': 'direct'},
                          {'type': 'selector', 'tag': 'fixture-group', 'outbounds': ['valid']}]
        source = self.file('valid-converted.json', json.dumps({'outbounds': with_non_nodes}))
        actual = self.convert([source], self.converter_output(with_non_nodes), expected=2)
        self.assertEqual(actual, {'valid': valid, 'legacy-ss': ss})

    def test_invalid_notice_and_reserved_proxy_rows_keep_existing_filter_semantics(self):
        valid = {'type': 'vmess', 'tag': 'valid', 'server': 'vmess.example.invalid',
                 'server_port': 443, 'uuid': '00000000-0000-4000-8000-000000000001'}
        for tag in ('剩余流量：100GB', 'proxy', 'magicnet-chain-fixture'):
            with self.subTest(tag=tag):
                # These labels are already excluded from imported nodes.
                # Their placeholder endpoint fields must not reject a valid peer.
                placeholder = {'type': 'shadowsocks', 'tag': tag,
                               'server': 'placeholder.example.invalid', 'server_port': 0}
                converted = [valid, placeholder]
                source = self.file('ignored-placeholder.json', json.dumps({'outbounds': converted}))
                actual = self.convert([source], self.converter_output(converted), expected=1)
                self.assertEqual(actual, {'valid': valid})

    def legacy_shadowsocks_fixture(self):
        vmess = {'v': '2', 'ps': 'vmess-peer', 'add': 'vmess.example.invalid', 'port': '443',
                 'id': '00000000-0000-4000-8000-000000000001', 'aid': '0', 'net': 'tcp',
                 'type': 'none', 'tls': ''}
        links = ['vmess://' + base64.b64encode(json.dumps(vmess).encode()).decode()]
        expected = [
            {'type': 'vmess', 'tag': 'vmess-peer', 'server': 'vmess.example.invalid',
             'server_port': 443, 'uuid': vmess['id'], 'security': 'auto', 'alter_id': 0},
        ]
        for index, encoder in enumerate((base64.b64encode, base64.urlsafe_b64encode)):
            tag = f'[US] legacy-{index}'
            server = f'ss-{index}.example.invalid'
            auth = f'aes-256-gcm:fixture-password@{server}:443'
            encoded = encoder(auth.encode()).decode()
            if index:
                encoded = encoded.rstrip('=')
            links.append(f'ss://{encoded}#{tag}')
            expected.append({'type': 'shadowsocks', 'tag': tag, 'server': server,
                             'server_port': 443, 'method': 'aes-256-gcm',
                             'password': 'fixture-password'})
        return '\n'.join(links) + '\n', expected

    def test_legacy_shadowsocks_native_count_and_converter_fallback(self):
        content, expected = self.legacy_shadowsocks_fixture()
        source = self.file('legacy-links', content)
        cp = self.shell(f'magicnet_singbox_count_source_native_nodes {source} {self.root / "legacy-count"}')
        self.assertEqual(cp.stdout.strip(), '3')
        malformed = [expected[0]] + [
            {'type': 'shadowsocks', 'tag': node['tag'], 'server': 'encoded-legacy-authority',
             'server_port': 0} for node in expected[1:]
        ]
        nodes, status = self.native_update(content, converter=self.converter_output(malformed))
        self.assertIsNotNone(nodes, status)
        actual = {node['tag']: node for node in nodes if node.get('server')}
        self.assertEqual(set(actual), {node['tag'] for node in expected})
        for node in expected[1:]:
            self.assertEqual(actual[node['tag']], node)
        self.assertEqual((self.root / 'native-counts').read_text(), '3 0\n')

    @unittest.skipUnless(CONVERTER, 'real converter is exercised by the evidence job')
    def test_real_legacy_shadowsocks_keeps_all_nodes(self):
        content, expected = self.legacy_shadowsocks_fixture()
        nodes, status = self.native_update(content, converter=CONVERTER)
        self.assertIsNotNone(nodes, status)
        actual = {node['tag']: node for node in nodes if node.get('server')}
        self.assertEqual(set(actual), {node['tag'] for node in expected})
        for node in expected[1:]:
            self.assertEqual(actual[node['tag']], node)

    def converter_output(self, nodes):
        output = self.file('converter-output.json', json.dumps({'outbounds': nodes}))
        converter = self.file('converter', '#!/bin/sh\nwhile [ "$#" -gt 0 ]; do case "$1" in -o) out="$2"; shift;; esac; shift; done\n'
                              f'cp {shlex.quote(str(output))} "$out"\n')
        converter.chmod(0o700)
        return converter

    def test_notice_rows_do_not_make_complete_reality_source_incomplete(self):
        content, expected = self.reality_fixture()
        nodes, status = self.native_update(content, converter=self.converter_output(expected))
        self.assertIsNotNone(nodes, status)
        imported = [node for node in nodes if node.get('server')]
        self.assertEqual(imported, expected[:10])
        self.assertEqual((self.root / 'native-counts').read_text(), '10 10\n')

    def test_lost_reality_node_cannot_be_hidden_by_converter_padding(self):
        content, expected = self.reality_fixture()
        padding = [
            ('missing', None),
            ('duplicate tag', dict(expected[0])),
            ('reserved tag', {**expected[0], 'tag': 'proxy'}),
            ('non-proxy', {'type': 'direct', 'tag': 'extra-direct'}),
            ('invalid protocol fields', {**expected[9], 'uuid': ''}),
        ]
        for name, extra in padding:
            with self.subTest(padding=name):
                output = expected[:9] + expected[10:] + ([] if extra is None else [extra])
                nodes, status = self.native_update(content, converter=self.converter_output(output))
                self.assertTrue(nodes is None, 'incomplete converter output reached configuration staging')
                self.assertIn('convert failed incomplete_conversion', status)

    @unittest.skipUnless(CONVERTER, 'real converter is exercised by the evidence job')
    def test_real_reality_source_with_notice_rows(self):
        content, expected = self.reality_fixture()
        nodes, status = self.native_update(content, converter=CONVERTER)
        self.assertIsNotNone(nodes, status)
        imported = [node for node in nodes if node.get('server')]
        self.assertEqual([node['tag'] for node in imported], [node['tag'] for node in expected[:10]])
        for node in imported:
            self.assertEqual(node['tls'], expected[0]['tls'])
            self.assertEqual(node['flow'], 'xtls-rprx-vision')
        self.assertEqual((self.root / 'native-counts').read_text(), '10 10\n')

    @unittest.skipUnless(CONVERTER, 'real converter is exercised by the evidence job')
    def test_real_converter_preserves_repeated_source_names(self):
        content, expected = self.reality_fixture()
        # The packaged converter gives repeated source names distinct tags.
        # Validate those results before name filters remove the notice rows.
        content = content.replace('name: "reality-1"', 'name: "reality-0"')
        content = content.replace('name: "客服说明"', 'name: "入口公告"')
        nodes, status = self.native_update(content, converter=CONVERTER)
        self.assertIsNotNone(nodes, status)
        imported = [node for node in nodes if node.get('server')]
        self.assertEqual(len(imported), 10)
        self.assertEqual(len({node['tag'] for node in imported}), 10)
        self.assertEqual([node['server'] for node in imported], [node['server'] for node in expected[:10]])
        self.assertEqual((self.root / 'native-counts').read_text(), '10 10\n')

    def native_update(self, content, converter=False):
        source = self.file('native-source', content)
        captured = self.root / 'candidate-outbounds.json'
        status = self.root / 'native-status'
        active = self.root / 'module/.config/sing-box/config.json'
        active.parent.mkdir(parents=True, exist_ok=True)
        if not active.exists():
            active.write_text('{"outbounds":[]}\n')
        captured.unlink(missing_ok=True)
        status.unlink(missing_ok=True)
        previous = active.read_bytes()
        converter_control = """
magicnet_singbox_proxylink_bin() { printf '/fixture-converter\\n'; }
magicnet_singbox_build_outbounds_with_proxylink() {
  printf '%s\\n' '[{"type":"trojan","tag":"converted","server":"192.0.2.10","server_port":443,"password":"fixture","tls":{"enabled":true,"server_name":"tls.example.invalid","alpn":["h2"]},"transport":{"type":"ws","path":"/fixture"}}]' >"$2"
  printf '1 0\\n'
}
""" if converter else ''
        if isinstance(converter, Path):
            converter_control = f"magicnet_singbox_proxylink_bin() {{ printf '%s\\n' {shlex.quote(str(converter))}; }}\n"
        if converter == 'failed':
            converter_control = '''
magicnet_singbox_proxylink_bin() { printf '/fixture-converter\\n'; }
magicnet_singbox_build_outbounds_with_proxylink() { return 1; }
'''
        self.shell(f"""
info() {{ :; }}; warn() {{ :; }}; error() {{ :; }}; success() {{ :; }}
magicnet_singbox_status_value() {{ printf '0\\n'; }}
magicnet_singbox_is_running() {{ return 1; }}
magicnet_singbox_transaction_begin() {{ return 0; }}
magicnet_singbox_update_cleanup_stage() {{ :; }}
magicnet_singbox_update_status() {{ printf '%s %s %s\\n' "$@" >>{shlex.quote(str(status))}; }}
magicnet_singbox_fetch_subscription() {{
  mkdir -p "${{1%/*}}/sources"
  cp {shlex.quote(str(source))} "${{1%/*}}/sources/offline"
  printf '%s\\n' "${{1%/*}}/sources/offline" >"$1"
}}
# Capture the real native result before any config install or core restart.
magicnet_singbox_update_config_with_nodes() {{
  cp "$1" {shlex.quote(str(captured))}
  printf '%s %s\\n' "$_imported" "$_skipped" >{shlex.quote(str(self.root / "native-counts"))}
  return 1
}}
MAGICNET_PROXYLINK_ENABLED={int(bool(converter))}
MAGICNET_SUB_SOURCE_FILE={shlex.quote(str(source))}
{converter_control}
magicnet_singbox_update_subscription_unlocked
""", success=False)
        self.assertEqual(active.read_bytes(), previous)
        nodes = json.loads(captured.read_text()) if captured.exists() else None
        return nodes, status.read_text()

    def test_native_literal_quoted_keys_preserve_tls_server_name(self):
        for sni_key in ('sni', '"sni"', "'sni'", 'servername', '"servername"', "'servername'"):
            for flow in (False, True):
                with self.subTest(key=sni_key, flow=flow):
                    fields = [('name', 'tls-fixture'), ('type', 'trojan'),
                              ('server', '192.0.2.10'), ('port', '443'),
                              ('password', 'fixture'), (sni_key, 'tls.example.invalid')]
                    if flow:
                        content = 'proxies:\n  - {' + ', '.join(k + ': ' + v for k, v in fields) + '}\n'
                    else:
                        content = 'proxies:\n  - ' + '\n    '.join(k + ': ' + v for k, v in fields) + '\n'
                    nodes, _ = self.native_update(content)
                    self.assertIsNotNone(nodes)
                    node = next(n for n in nodes if n.get('server'))
                    self.assertEqual(node['tls']['server_name'], 'tls.example.invalid')
                    self.assertNotIn('insecure', node['tls'])

    def test_native_literal_quoted_mapping_keys_and_spaced_colons(self):
        content = """proxies:
  - "name" : tls-fixture
    'type' : trojan
    "server" : 192.0.2.10
    'port' : 443
    "password" : fixture
    'sni' : tls.example.invalid
"""
        nodes, _ = self.native_update(content)
        self.assertIsNotNone(nodes)
        node = next(n for n in nodes if n.get('server'))
        self.assertEqual(node['tls']['server_name'], 'tls.example.invalid')
        self.assertNotIn('insecure', node['tls'])

    def test_native_quoted_password_preserves_mapping_punctuation(self):
        values = [
            ('"fixture, alpn: h2"', 'fixture, alpn: h2'),
            ('"fixture#literal, sni: decoy.invalid"', 'fixture#literal, sni: decoy.invalid'),
            ('fixture#literal', 'fixture#literal'),
            (r"'fixture\path'", r'fixture\path'),
            ("'can''t, alpn: h2'", "can't, alpn: h2"),
            ("'fixture { alpn: h2 }, sni: decoy.invalid'", 'fixture { alpn: h2 }, sni: decoy.invalid'),
        ]
        for password, expected in values:
            for flow in (False, True):
                with self.subTest(password=password, flow=flow):
                    fields = [('name', 'tls-fixture'), ('type', 'trojan'),
                              ('server', '192.0.2.10'), ('port', '443'),
                              ('password', password), ('sni', 'tls.example.invalid')]
                    if flow:
                        content = 'proxies:\n  - {' + ', '.join(k + ': ' + v for k, v in fields) + '}\n'
                    else:
                        content = 'proxies:\n  - ' + '\n    '.join(k + ': ' + v for k, v in fields) + '\n'
                    nodes, _ = self.native_update(content)
                    self.assertIsNotNone(nodes)
                    node = next(n for n in nodes if n.get('server'))
                    self.assertEqual(node['password'], expected)
                    self.assertEqual(node['tls']['server_name'], 'tls.example.invalid')
                    self.assertNotIn('insecure', node['tls'])

    def test_native_complex_yaml_scalars_require_converter(self):
        ordinary = '  - name: ordinary\n    type: trojan\n    server: 192.0.2.10\n    port: 443\n    password: fixture\n    sni: tls.example.invalid\n'
        cases = [
            ('sni', '|\n      tls.example.invalid'),
            ('sni', '>-\n      tls.example.invalid'),
            ('sni', '*tls_name'),
            ('sni', '[tls.example.invalid]'),
            ('sni', '{host: tls.example.invalid}'),
            ('sni', r'"tls.example.\u0069nvalid"'),
            ('sni', '!!str tls.example.invalid'),
            ('servername', '&tls_name tls.example.invalid'),
        ]
        for value in ('!!bool true', '*tls_flag', '[true]', '|\n      true', 'unknown'):
            cases.append(('tls', value))
        for key in ('name', 'type', 'server', 'port', 'password', 'uuid', 'network',
                    'tls', 'insecure', 'skip-cert-verify'):
            cases.append((key, r'"tr\u0075e"'))
        for key, value in cases:
            for flow in (False, True):
                if flow and '\n' in value:
                    continue
                with self.subTest(key=key, value=value, flow=flow):
                    fields = {'name': 'advanced', 'type': 'vmess' if key == 'tls' else 'trojan',
                              'server': '192.0.2.10', 'port': '443', 'password': 'fixture',
                              'uuid': '00000000-0000-4000-8000-000000000001'}
                    fields[key] = value
                    if flow:
                        content = 'proxies:\n  - {' + ', '.join('"' + k + '": ' + v for k, v in fields.items()) + '}\n' + ordinary
                    else:
                        content = 'proxies:\n  - ' + '\n    '.join('"' + k + '": ' + v for k, v in fields.items()) + '\n' + ordinary
                    nodes, status = self.native_update(content)
                    self.assertIsNone(nodes)
                    self.assertIn('convert failed incomplete_conversion', status)

    def test_native_literal_boolean_tls_values_keep_their_intent(self):
        for value, enabled in (('true', True), ('True', True), ('"true"', True),
                               ("'true'", True), ('false', False), ('"false"', False)):
            with self.subTest(value=value):
                content = 'proxies:\n  - {name: fixture, type: vmess, server: 192.0.2.10, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: ' + value + ', sni: tls.example.invalid}\n'
                nodes, _ = self.native_update(content)
                self.assertIsNotNone(nodes)
                node = next(n for n in nodes if n.get('server'))
                if enabled:
                    self.assertEqual(node['tls']['server_name'], 'tls.example.invalid')
                    self.assertNotIn('insecure', node['tls'])
                else:
                    self.assertNotIn('tls', node)

    def test_converter_success_remains_available_for_complex_scalars(self):
        content = 'proxies:\n  - {name: fixture, type: trojan, server: 192.0.2.10, port: 443, password: fixture, "sni": "tls.example.\\u0069nvalid"}\n'
        nodes, _ = self.native_update(content, converter=True)
        self.assertIsNotNone(nodes)
        self.assertEqual(nodes[0]['tls']['server_name'], 'tls.example.invalid')
        self.assertNotIn('insecure', nodes[0]['tls'])

    def test_native_yaml_tls_and_transport_options_require_converter(self):
        ordinary = '  - name: ordinary\n    type: trojan\n    server: 192.0.2.10\n    port: 443\n    password: fixture\n    sni: tls.example.invalid\n'
        for field in ('network: ws', 'network: grpc', 'skip-cert-verify: true', 'insecure: true',
                      'type: wireguard', 'alpn: [h2, http/1.1]',
                      '"alpn": [h2]', "'ws-opts': {path: /fixture}",
                      r'"\u0073ni": tls.example.invalid'):
            with self.subTest(field=field):
                content = 'proxies:\n' + ordinary.replace('ordinary', 'advanced') + '    ' + field + '\n' + ordinary
                nodes, status = self.native_update(content)
                self.assertIsNone(nodes)
                self.assertIn('convert failed incomplete_conversion', status)
        for key in ('alpn', '"alpn"', "'alpn'"):
            with self.subTest(flow_key=key):
                content = 'proxies:\n  - {name: advanced, type: trojan, server: 192.0.2.10, port: 443, password: fixture, sni: tls.example.invalid, ' + key + ': [h2, http/1.1]}\n' + ordinary
                nodes, status = self.native_update(content)
                self.assertIsNone(nodes)
                self.assertIn('convert failed incomplete_conversion', status)

    def test_native_share_transport_cannot_be_silently_dropped(self):
        valid = 'trojan://fixture@192.0.2.10:443?sni=tls.example.invalid#ordinary\n'
        cases = [
            'trojan://fixture@192.0.2.10:443?sni=tls.example.invalid&type=ws&path=%2Ffixture#advanced',
            'trojan://fixture@192.0.2.10:443?sni=tls.example.invalid&type=grpc&serviceName=fixture#advanced',
            'vless://00000000-0000-4000-8000-000000000001@192.0.2.10:443?security=tls&sni=tls.example.invalid&type=ws#advanced',
            'vless://00000000-0000-4000-8000-000000000001@192.0.2.10:443?security=tls&sni=tls.example.invalid&alpn=h2#advanced',
        ]
        vmess = {'ps': 'advanced', 'add': '192.0.2.10', 'port': '443',
                 'id': '00000000-0000-4000-8000-000000000001', 'aid': '0',
                 'net': 'grpc', 'path': 'fixture-service', 'tls': 'tls', 'sni': 'tls.example.invalid'}
        cases.append('vmess://' + base64.b64encode(json.dumps(vmess).encode()).decode())
        for advanced in cases:
            with self.subTest(scheme=advanced.split(':')[0], index=cases.index(advanced)):
                nodes, status = self.native_update(advanced + '\n' + valid)
                self.assertIsNone(nodes)
                self.assertIn('convert failed incomplete_conversion', status)

    def test_failed_converter_cannot_fall_back_to_incomplete_tls_config(self):
        content = 'proxies:\n  - {name: fixture, type: trojan, server: 192.0.2.10, port: 443, password: fixture, "alpn": [h2]}\n'
        nodes, status = self.native_update(content, converter='failed')
        self.assertIsNone(nodes)
        self.assertIn('convert failed incomplete_conversion', status)

    def test_corrupt_base64_source_cannot_import_a_decoded_prefix(self):
        encoded = base64.b64encode(LINK.encode()).decode()
        for content in (encoded + '!broken-encoding!', encoded + 'A', encoded + '===='):
            for converter in (False, 'failed'):
                with self.subTest(content=content, converter=converter):
                    nodes, status = self.native_update(content, converter=converter)
                    self.assertIsNone(nodes, 'a corrupt encoded source reached configuration staging')
                    self.assertIn('convert failed incomplete_conversion', status)

    def test_failed_base64_decoder_cannot_import_its_output(self):
        # A decoder can produce complete URI lines before reporting an I/O or
        # syntax error. Its exit status must survive subsequent text filters.
        self.prefix += f"base64() {{ printf '%s' {shlex.quote(LINK)}; return 1; }}\n"
        encoded = base64.b64encode(LINK.encode()).decode()
        nodes, status = self.native_update(encoded, converter='failed')
        self.assertIsNone(nodes)
        self.assertIn('convert failed incomplete_conversion', status)

    def test_native_base64_alphabets_wrapping_and_padding_remain_supported(self):
        link = 'trojan://fixture@192.0.2.10:443?sni=tls.example.invalid#???~~~x\n'
        encoded = base64.b64encode(link.encode()).decode()
        urlsafe = base64.urlsafe_b64encode(link.encode()).decode()
        self.assertIn('+', encoded)
        self.assertIn('/', encoded)
        self.assertTrue(encoded.endswith('='))
        cases = (encoded, '\r\n'.join(encoded[i:i + 17] for i in range(0, len(encoded), 17)),
                 urlsafe, urlsafe.rstrip('='))
        for content in cases:
            with self.subTest(content=content):
                nodes, status = self.native_update(content, converter='failed')
                self.assertIsNotNone(nodes, status)
                imported = [node for node in nodes if node.get('server')]
                self.assertEqual(len(imported), 1)
                self.assertEqual(imported[0]['tag'], '???~~~x')
                self.assertEqual(imported[0]['tls']['server_name'], 'tls.example.invalid')

    def test_native_share_unsupported_schemes_and_options_require_converter(self):
        valid = 'trojan://fixture@192.0.2.10:443?sni=tls.example.invalid#ordinary\n'
        cases = [
            'wireguard://fixture@192.0.2.10:443#unknown',
            'ss://aes-128-gcm:fixture@192.0.2.10:443?plugin=obfs-local%3Bobfs%3Dtls#advanced',
            'hy2://fixture@192.0.2.10:443?obfs=salamander&obfs-password=fixture#advanced',
            'hysteria2://fixture@192.0.2.10:443?insecure=1#advanced',
            'trojan://fixture@192.0.2.10:443?fp=chrome#advanced',
            'trojan://fixture@192.0.2.10:443?sni|servername=tls.example.invalid#compound-key',
            'anytls://fixture@192.0.2.10:443?skip-cert-verify=1#advanced',
            'tuic://uuid:fixture@192.0.2.10:443?disable_sni=1#advanced',
            'vless://uuid@192.0.2.10:443?security=xtls#advanced',
            'vless://uuid@192.0.2.10:443?security=tls&insecure=1#advanced',
            'vless://uuid@192.0.2.10:443?security=tls&pbk=fixture#advanced',
        ]
        vmess = {'ps': 'advanced', 'add': '192.0.2.10', 'port': '443',
                 'id': '00000000-0000-4000-8000-000000000001', 'aid': '0',
                 'net': 'tcp', 'tls': 'tls', 'sni': 'tls.example.invalid'}
        for key, value in (('alpn', 'h2'), ('fp', 'chrome'), ('type', 'http'), ('path', '/fixture')):
            node = dict(vmess, **{key: value})
            cases.append('vmess://' + base64.b64encode(json.dumps(node).encode()).decode())
        for advanced in cases:
            for ordinary_first in (False, True):
                with self.subTest(scheme=advanced.split(':')[0], index=cases.index(advanced), ordinary_first=ordinary_first):
                    content = valid + advanced + '\n' if ordinary_first else advanced + '\n' + valid
                    nodes, status = self.native_update(content)
                    self.assertIsNone(nodes)
                    self.assertIn('convert failed incomplete_conversion', status)
        # Encoded sources must keep unknown URI lines for the same preflight.
        content = base64.b64encode((valid + cases[0] + '\n').encode()).decode()
        nodes, status = self.native_update(content)
        self.assertIsNone(nodes)
        self.assertIn('convert failed incomplete_conversion', status)
        for converter in ('failed', True):
            nodes, status = self.native_update(valid + cases[1] + '\n', converter=converter)
            if converter == 'failed':
                self.assertIsNone(nodes)
                self.assertIn('convert failed incomplete_conversion', status)
            else:
                self.assertIsNotNone(nodes)
                self.assertEqual(nodes[0]['tag'], 'converted')

    def test_native_share_supported_options_remain_faithful(self):
        vmess = {'v': '2', 'ps': 'ws', 'add': '192.0.2.10', 'port': '443',
                 'id': '00000000-0000-4000-8000-000000000001', 'aid': '0',
                 'net': 'ws', 'path': '/fixture', 'host': 'ws.example.invalid',
                 'tls': 'tls', 'sni': 'tls.example.invalid'}
        content = '\n'.join([
            '# fixture metadata', 'information only',
            'ss://aes-128-gcm:fixture@192.0.2.10:443#ss',
            'socks5://fixture:password@192.0.2.10:1080#socks',
            'hy2://fixture@192.0.2.10:443?sni=tls.example.invalid&alpn=h3#hy2',
            'trojan://fixture@192.0.2.10:443?peer=tls.example.invalid&alpn=h2&type=tcp&network=tcp#trojan',
            'anytls://fixture@192.0.2.10:443?fingerprint=chrome&sni=tls.example.invalid&alpn=h2#anytls',
            'tuic://uuid:fixture@192.0.2.10:443?sni=tls.example.invalid&congestion-controller=bbr&udp-relay-mode=native&alpn=h3#tuic',
            'vless://uuid@192.0.2.10:443?security=reality&sni=tls.example.invalid&fp=chrome&pbk=fixture&sid=abcd&flow=xtls-rprx-vision&type=tcp#vless',
            'vmess://' + base64.b64encode(json.dumps(vmess).encode()).decode(),
        ]) + '\n'
        # Information and comments are not node URIs and do not affect counts.
        # Keep a URI first because plain-text metadata is not base64 content.
        lines = content.splitlines()
        content = '\n'.join([lines[2], *lines[:2], *lines[3:]]) + '\n'
        nodes, _ = self.native_update(content)
        self.assertIsNotNone(nodes)
        by_tag = {node['tag']: node for node in nodes if node.get('server')}
        self.assertEqual(len(by_tag), 8)
        self.assertEqual((by_tag['ss']['method'], by_tag['ss']['password']), ('aes-128-gcm', 'fixture'))
        self.assertEqual((by_tag['socks']['username'], by_tag['socks']['password']), ('fixture', 'password'))
        for tag in ('hy2', 'trojan', 'anytls', 'tuic'):
            self.assertEqual(by_tag[tag]['tls']['server_name'], 'tls.example.invalid')
            self.assertNotIn('insecure', by_tag[tag]['tls'])
        self.assertEqual(by_tag['hy2']['tls']['alpn'], ['h3'])
        self.assertEqual(by_tag['trojan']['tls']['alpn'], ['h2'])
        self.assertEqual(by_tag['anytls']['tls']['utls']['fingerprint'], 'chrome')
        self.assertEqual(by_tag['tuic']['congestion_control'], 'bbr')
        self.assertEqual(by_tag['tuic']['udp_relay_mode'], 'native')
        self.assertEqual(by_tag['tuic']['tls']['alpn'], ['h3'])
        self.assertEqual(by_tag['vless']['tls']['reality'], {'enabled': True, 'public_key': 'fixture', 'short_id': 'abcd'})
        self.assertEqual(by_tag['vless']['flow'], 'xtls-rprx-vision')
        self.assertEqual(by_tag['ws']['transport'], {'type': 'ws', 'path': '/fixture', 'headers': {'Host': 'ws.example.invalid'}})
        self.assertEqual(by_tag['ws']['tls']['server_name'], 'tls.example.invalid')

    def test_converter_success_preserves_advanced_options_without_native_rejection(self):
        content = 'proxies:\n  - {name: fixture, type: trojan, server: 192.0.2.10, port: 443, password: fixture, "alpn": [h2], network: ws}\n'
        nodes, _ = self.native_update(content, converter=True)
        self.assertIsNotNone(nodes)
        self.assertEqual(nodes[0]['tls']['alpn'], ['h2'])
        self.assertEqual(nodes[0]['transport']['path'], '/fixture')
        self.assertNotIn('insecure', nodes[0]['tls'])

    def singbox_multiplex_fixture(self):
        multiplex = {
            'enabled': True,
            'protocol': 'smux',
            'max_connections': 4,
            'max_streams': 512,
            'padding': True,
        }
        source = self.file('singbox-multiplex.json', json.dumps({'outbounds': [
            {
                'type': 'trojan', 'tag': 'hk-mux', 'server': '192.0.2.10',
                'server_port': 443, 'password': 'fixture',
                'tls': {'enabled': True, 'server_name': 'tls.example.invalid'},
                'transport': {
                    'type': 'ws', 'path': '/fixture',
                    'headers': {'Host': 'tls.example.invalid'},
                },
                'multiplex': multiplex,
            },
            {
                'type': 'shadowsocks', 'tag': 'jp-mux', 'server': '192.0.2.20',
                'server_port': 27311, 'method': '2022-blake3-aes-128-gcm',
                'password': 'fixture:fixture', 'multiplex': multiplex,
            },
            {
                'type': 'trojan', 'tag': 'plain-control', 'server': '192.0.2.30',
                'server_port': 443, 'password': 'fixture',
                'tls': {'enabled': True, 'server_name': 'plain.example.invalid'},
            },
        ]}))
        return source, multiplex

    def check_singbox_multiplex_preserved(self, converter):
        source, multiplex = self.singbox_multiplex_fixture()
        nodes = self.convert([source], converter, expected=3)
        self.assertEqual(nodes['hk-mux']['multiplex'], multiplex)
        self.assertEqual(nodes['jp-mux']['multiplex'], multiplex)
        self.assertNotIn('multiplex', nodes['plain-control'])

    def test_singbox_json_multiplex_survives_converter_field_projection(self):
        jq = shlex.quote(shutil.which('jq') or 'jq')
        converter = self.file('converter', '#!/bin/sh\n'
            'while [ "$#" -gt 0 ]; do case "$1" in -singbox) src="$2"; shift;; '
            '-o) out="$2"; shift;; esac; shift; done\n'
            f'{jq} \'del(.outbounds[].multiplex)\' "$src" >"$out"\n')
        converter.chmod(0o700)
        self.check_singbox_multiplex_preserved(converter)

    @unittest.skipUnless(CONVERTER, 'real converter is exercised by the evidence job')
    def test_real_singbox_json_multiplex_survives_converter_field_projection(self):
        self.check_singbox_multiplex_preserved(CONVERTER)


    def restore_mux(self, source, converted, success=True):
        inp = self.file('source.json', json.dumps({'outbounds': source}))
        out = self.file('output.json', json.dumps({'outbounds': converted}))
        self.shell(f'magicnet_singbox_proxylink_restore_multiplex {inp} {out}', success=success)
        self.assertFalse(list(self.root.glob('output.json.multiplex.*')))
        return json.loads(out.read_text())['outbounds']

    def test_multiplex_distinguishes_plain_peers_and_generated_tags(self):
        base = dict(type='trojan', server='192.0.2.1', server_port=443)
        mux = {'enabled': True, 'protocol': 'smux'}
        named = dict(base, tag='peer', password='plain')
        second = dict(base, tag='peer', password='other')
        no_tag = dict(base, password='untagged')
        source = [named, dict(second, multiplex=mux), dict(no_tag, multiplex=mux)]
        converted = [dict(no_tag, tag='node_3'), named, dict(second, tag='peer_2')]
        restored = self.restore_mux(source, converted)
        self.assertEqual(restored, [dict(converted[0], multiplex=mux), named,
                                    dict(converted[2], multiplex=mux)])

    def test_multiplex_rejects_ambiguous_projection_without_rewriting_output(self):
        base = dict(type='trojan', tag='peer', server='192.0.2.1', server_port=443,
                    password='fixture')
        source = [base, dict(base, multiplex={'enabled': True})]
        self.assertEqual(self.restore_mux(source, [base], success=False), [base])

    def test_multiplex_does_not_guess_an_unrelated_numbered_tag(self):
        base = dict(type='trojan', server='192.0.2.1', server_port=443)
        converted = [dict(base, tag='independent_2')]
        source = [dict(base, tag='independent', multiplex={'enabled': True})]
        self.assertEqual(self.restore_mux(source, converted), converted)

    def test_multiplex_timeout_keeps_converter_output_intact(self):
        source = self.file('input.json', '{"outbounds":[]}')
        out = self.file('original.json', '{"outbounds":[]}')
        self.shell('magicnet_singbox_run_proxylink() { return 124; }\n'
                   f'magicnet_singbox_proxylink_restore_multiplex {source} {out}', success=False)
        self.assertEqual(out.read_text(), '{"outbounds":[]}')
        self.assertFalse(list(self.root.glob('original.json.multiplex.*')))

    def test_multiplex_index_handles_many_reordered_nodes(self):
        base = dict(type='trojan', server='192.0.2.1', server_port=443)
        nodes = [dict(base, tag=f'peer-{i}') for i in range(2000)]
        source = [dict(n, multiplex={'enabled': bool(i % 2)}) for i, n in enumerate(nodes)]
        self.assertEqual(self.restore_mux(source, nodes[::-1]), source[::-1])

    @unittest.skipUnless(CONVERTER, 'pinned converter provides generated names')
    def test_real_multiplex_restores_only_the_matching_credentials(self):
        base = dict(type='trojan', server='192.0.2.1', server_port=443)
        mux = {'enabled': True, 'protocol': 'smux'}
        source = self.file('repeated.json', json.dumps({'outbounds': [
            dict(base, password='untagged', multiplex=mux),
            dict(base, tag='same', password='plain'),
            dict(base, tag='same', password='other', multiplex=mux),
        ]}))
        nodes = self.convert([source], CONVERTER, expected=3)
        self.assertEqual(nodes['node_1']['multiplex'], mux)
        self.assertNotIn('multiplex', nodes['same'])
        self.assertEqual(nodes['same_2']['multiplex'], mux)

    def convert(self, files, converter, expected=0, success=True):
        sources = self.file('sources.txt', ''.join(str(p) + '\n' for p in files))
        out = self.root / 'out.json'
        self.shell(f'''magicnet_singbox_proxylink_bin() {{ printf '%s\\n' {shlex.quote(str(converter))}; }}
magicnet_singbox_build_outbounds_with_proxylink {sources} {out} {expected}
''', success=success)
        if success:
            nodes = [n for n in json.loads(out.read_text()) if 'server' in n]
            self.assertEqual(len(nodes), expected)
            return {n['tag']: n for n in nodes}
        return None

    @unittest.skipUnless(CONVERTER, 'real converter is exercised by the evidence job')
    def test_real_mixed_yaml_flow_share_links_and_singbox_json(self):
        json_source = self.file('nodes.json', json.dumps({'outbounds': [{'type': 'trojan', 'tag': 'json-node', 'server': 'json.invalid', 'server_port': 443, 'password': 'fixture'}]}))
        nodes = self.convert([self.file('nested.yaml', NESTED), self.file('flow.yaml', FLOW), self.file('links.txt', LINK), json_source], CONVERTER, 5)
        self.assertEqual(nodes['nested-tls']['tls']['alpn'], ['h2', 'http/1.1'])
        self.assertEqual(nodes['nested-tls']['tls']['server_name'], 'example.invalid')
        self.assertEqual(nodes['websocket']['transport'], {'type': 'ws', 'path': '/tunnel', 'headers': {'Host': 'ws.example.invalid'}})
        self.assertIn('sharing', nodes)
        self.assertIn('json-node', nodes)

    @unittest.skipUnless(CONVERTER, 'real converter is exercised by the evidence job')
    def test_real_bom_crlf_and_base64_yaml(self):
        bom = self.file('bom.yaml', '\ufeff' + NESTED.replace('\n', '\r\n'))
        self.convert([bom], CONVERTER, 2)
        encoded = self.file('encoded.txt', base64.b64encode(NESTED.encode()).decode())
        self.convert([encoded], CONVERTER, 2)


if __name__ == '__main__':
    unittest.main(argv=[__file__, *remaining])
