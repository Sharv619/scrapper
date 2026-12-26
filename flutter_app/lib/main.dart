import 'dart:async';
import 'dart:convert';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  runApp(const LaunchpadApp());
}

class LaunchpadApp extends StatelessWidget {
  const LaunchpadApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'Launchpad',
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xff087f86),
          brightness: Brightness.light,
        ),
        scaffoldBackgroundColor: const Color(0xfff5f7f2),
        useMaterial3: true,
        cardTheme: const CardThemeData(
          elevation: 0,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.all(Radius.circular(8)),
          ),
        ),
      ),
      home: const LaunchpadHome(),
    );
  }
}

class LaunchpadHome extends StatefulWidget {
  const LaunchpadHome({super.key});

  @override
  State<LaunchpadHome> createState() => _LaunchpadHomeState();
}

class _LaunchpadHomeState extends State<LaunchpadHome> {
  final _api = LaunchpadApi();
  int _screen = 0;
  Map<String, dynamic>? _status;
  Map<String, dynamic>? _audit;
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _boot();
  }

  Future<void> _boot() async {
    await _api.load();
    await _refreshAll();
  }

  Future<void> _refreshAll() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final status = await _api.getStatus();
      final audit = await _api.getLatestAudit();
      setState(() {
        _status = status;
        _audit = audit;
      });
    } catch (error) {
      setState(() => _error = '$error');
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  void _setAudit(Map<String, dynamic> audit) {
    setState(() => _audit = audit);
    unawaited(_refreshStatusOnly());
  }

  Future<void> _refreshStatusOnly() async {
    try {
      final status = await _api.getStatus();
      if (mounted) setState(() => _status = status);
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    final titles = ['Command', 'Chat', 'Ghost', 'Audit', 'Server'];
    final pages = [
      CommandScreen(status: _status, loading: _loading, error: _error),
      ChatScreen(api: _api, onAudit: _setAudit),
      GhostScreen(api: _api, onAudit: _setAudit),
      AuditScreen(audit: _audit),
      ServerScreen(api: _api, onSaved: _refreshAll),
    ];

    return Scaffold(
      appBar: AppBar(
        title: Text(titles[_screen]),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            onPressed: _refreshAll,
            icon: const Icon(Icons.refresh_rounded),
          ),
        ],
      ),
      body: SafeArea(child: pages[_screen]),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _screen,
        onDestinationSelected: (value) => setState(() => _screen = value),
        destinations: const [
          NavigationDestination(icon: Icon(Icons.dashboard_rounded), label: 'Center'),
          NavigationDestination(icon: Icon(Icons.chat_bubble_rounded), label: 'Chat'),
          NavigationDestination(icon: Icon(Icons.visibility_rounded), label: 'Ghost'),
          NavigationDestination(icon: Icon(Icons.receipt_long_rounded), label: 'Audit'),
          NavigationDestination(icon: Icon(Icons.settings_ethernet_rounded), label: 'Server'),
        ],
      ),
    );
  }
}

class CommandScreen extends StatelessWidget {
  const CommandScreen({
    required this.status,
    required this.loading,
    required this.error,
    super.key,
  });

  final Map<String, dynamic>? status;
  final bool loading;
  final String? error;

  @override
  Widget build(BuildContext context) {
    if (loading && status == null) {
      return const Center(child: CircularProgressIndicator());
    }
    if (error != null && status == null) {
      return CenterPad(child: Text(error!));
    }

    final workflows = listOfMaps(status?['workflows']);
    final metrics = mapOf(status?['system_metrics']);
    final badges = listOfMaps(status?['badges']);

    return RefreshableList(
      children: [
        HeroPanel(
          riskScore: status?['latest_risk_score'] ?? '—',
          auditCount: status?['audit_count'] ?? 0,
          vaultFiles: metrics['vault_files'] ?? 0,
          policyDocs: metrics['indexed_policy_documents'] ?? 0,
        ),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: badges.map((badge) => StatusChip(label: '${badge['label']}', tone: '${badge['tone']}')).toList(),
        ),
        const SectionTitle('Workflows'),
        ...workflows.map((workflow) => WorkflowTile(workflow: workflow)),
        const SectionTitle('Policy RAG'),
        InfoCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              KeyValue('Policy index', metrics['policy_index_ready'] == true ? 'Ready' : 'Missing'),
              KeyValue('Policy chunks', '${metrics['indexed_policy_chunks'] ?? 0}'),
              KeyValue('OpenRouter', metrics['openrouter_ready'] == true ? 'Configured' : 'Local fallback'),
              KeyValue('Cloud decisions', '${metrics['cloud_decisions'] ?? 0}'),
            ],
          ),
        ),
      ],
    );
  }
}

class ChatScreen extends StatefulWidget {
  const ChatScreen({required this.api, required this.onAudit, super.key});

  final LaunchpadApi api;
  final ValueChanged<Map<String, dynamic>> onAudit;

  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final _controller = TextEditingController(
    text: 'What Australian AI privacy and guardrail steps apply before sending PII to an AI model?',
  );
  final List<ChatMessage> _messages = [];
  bool _sending = false;
  Map<String, dynamic>? _lastResult;

  Future<void> _send() async {
    final text = _controller.text.trim();
    if (text.isEmpty || _sending) return;
    setState(() {
      _sending = true;
      _messages.add(ChatMessage(true, text));
      _controller.clear();
    });
    try {
      final result = await widget.api.chat(text);
      setState(() {
        _lastResult = result;
        _messages.add(ChatMessage(false, '${result['answer']}'));
      });
      widget.onAudit(mapOf(result['audit']));
    } catch (error) {
      setState(() => _messages.add(ChatMessage(false, 'Request failed: $error')));
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final sources = listOfMaps(_lastResult?['rag_sources']);
    final route = mapOf(_lastResult?['routing_decision']);
    return Column(
      children: [
        Expanded(
          child: ListView(
            padding: const EdgeInsets.all(14),
            children: [
              ..._messages.map((message) => ChatBubble(message: message)),
              if (_lastResult != null) ...[
                InfoCard(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      KeyValue('Risk', '${_lastResult?['risk_level'] ?? '—'}'),
                      KeyValue('Route', '${route['destination'] ?? '—'}'),
                      KeyValue('Ghosted prompt', '${_lastResult?['ghosted_prompt_preview'] ?? ''}'),
                    ],
                  ),
                ),
                const SectionTitle('Sources'),
                ...sources.map((source) => SourceTile(source: source)),
              ],
            ],
          ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 8, 12, 12),
          child: Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _controller,
                  minLines: 1,
                  maxLines: 4,
                  decoration: const InputDecoration(
                    hintText: 'Ask policy question or test PII/prompt injection',
                    border: OutlineInputBorder(),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton(
                onPressed: _sending ? null : _send,
                child: _sending ? const SizedBox.square(dimension: 18, child: CircularProgressIndicator(strokeWidth: 2)) : const Icon(Icons.send_rounded),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class GhostScreen extends StatefulWidget {
  const GhostScreen({required this.api, required this.onAudit, super.key});

  final LaunchpadApi api;
  final ValueChanged<Map<String, dynamic>> onAudit;

  @override
  State<GhostScreen> createState() => _GhostScreenState();
}

class _GhostScreenState extends State<GhostScreen> {
  bool _working = false;
  Map<String, dynamic>? _result;
  Future<http.Response>? _image;
  String? _error;

  Future<void> _pickAndUpload() async {
    setState(() {
      _working = true;
      _error = null;
    });
    try {
      final picked = await FilePicker.platform.pickFiles(withData: true);
      if (picked == null || picked.files.isEmpty) return;
      final file = picked.files.single;
      final bytes = file.bytes;
      if (bytes == null) throw Exception('Could not read selected file bytes');
      final result = await widget.api.ghostFile(file.name, bytes);
      if (!mounted) return;
      final path = result['redacted_image_url'];
      setState(() {
        _result = result;
        _image = path is String && path.isNotEmpty ? widget.api.getPreview(path) : null;
      });
      widget.onAudit(mapOf(result['audit']));
    } catch (error) {
      if (mounted) setState(() => _error = '$error');
    } finally {
      if (mounted) setState(() => _working = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final result = _result;
    final analysis = mapOf(result?['document_analysis']);
    final entities = listOfMaps(analysis['extracted_entities']);
    final route = mapOf(result?['routing_decision']);
    final previewState = switch (result?['preview_status']) {
      'masked' => 'Mask applied',
      'preview' => 'Preview available',
      'stored' => 'Stored',
      _ => 'Processed',
    };

    return RefreshableList(
      children: [
        FilledButton.icon(
          onPressed: _working ? null : _pickAndUpload,
          icon: _working ? const SizedBox.square(dimension: 18, child: CircularProgressIndicator(strokeWidth: 2)) : const Icon(Icons.upload_file_rounded),
          label: Text(_working ? 'Analyzing' : 'Upload document or image'),
        ),
        if (_error != null) ErrorCard(_error!),
        if (result != null) ...[
          InfoCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                KeyValue('File', '${result['original_filename']}'),
                KeyValue('Risk', '${result['risk_level']}'),
                KeyValue('Route', '${route['destination']}'),
                KeyValue('Vault', '${result['vault_confirmation']}'),
                KeyValue('Preview status', previewState),
                if ('${result['redaction_summary'] ?? ''}'.isNotEmpty)
                  KeyValue('Redaction', '${result['redaction_summary']}'),
              ],
            ),
          ),
          const SectionTitle('Document Analysis'),
          InfoCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                KeyValue('Document type', '${analysis['document_type'] ?? 'unknown'}'),
                const SizedBox(height: 8),
                Text('Detected fields', style: Theme.of(context).textTheme.titleSmall),
                if (entities.isEmpty) const Text('No structured fields detected.'),
                ...entities.map((entity) => Text(
                  '${entity['field_name'] ?? 'Unknown field'}${entity['pii'] == true ? ' (sensitive)' : ''}',
                )),
              ],
            ),
          ),
          if (_image != null) ...[
            const SectionTitle('Private Image Preview'),
            const Text('Review the preview before sharing. Heuristic masking may miss sensitive content.'),
            RedactedImagePreview(response: _image!),
          ],
          const SectionTitle('File Summary'),
          CodeBox('${result['ghosted_output_preview'] ?? ''}'),
        ],
      ],
    );
  }
}

class AuditScreen extends StatelessWidget {
  const AuditScreen({required this.audit, super.key});

  final Map<String, dynamic>? audit;

  @override
  Widget build(BuildContext context) {
    final data = audit;
    if (data == null) {
      return const CenterPad(child: Text('No audit loaded yet.'));
    }
    final sources = listOfMaps(data['rag_sources']);
    return RefreshableList(
      children: [
        InfoCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              KeyValue('Request', '${data['request_id']}'),
              KeyValue('Workflow', '${data['workflow']}'),
              KeyValue('Risk score', '${data['risk_score'] ?? '—'}'),
              KeyValue('Provider', '${data['provider']}'),
              KeyValue('Data residency', '${data['data_residency']}'),
            ],
          ),
        ),
        const SectionTitle('Sources'),
        ...sources.map((source) => SourceTile(source: source)),
        const SectionTitle('reasoning_manifest.json'),
        CodeBox(const JsonEncoder.withIndent('  ').convert(data)),
      ],
    );
  }
}

class ServerScreen extends StatefulWidget {
  const ServerScreen({required this.api, required this.onSaved, super.key});

  final LaunchpadApi api;
  final VoidCallback onSaved;

  @override
  State<ServerScreen> createState() => _ServerScreenState();
}

class _ServerScreenState extends State<ServerScreen> {
  late final TextEditingController _controller;
  final _tokenController = TextEditingController();
  String? _message;
  bool _testing = false;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(text: widget.api.baseUrl);
  }

  @override
  void dispose() {
    _controller.dispose();
    _tokenController.dispose();
    super.dispose();
  }

  Future<void> _saveAndTest() async {
    setState(() {
      _testing = true;
      _message = null;
    });
    try {
      await widget.api.setBaseUrl(_controller.text.trim());
      widget.api.token = _tokenController.text;
      _tokenController.clear();
      final status = await widget.api.getPolicyStatus(checkLlm: true);
      setState(() {
        _message = 'Connected. Policy docs: ${status['indexed_documents']}, chunks: ${status['indexed_chunks']}, OpenRouter: ${status['openrouter_ready']}';
      });
      widget.onSaved();
    } catch (error) {
      setState(() => _message = 'Connection failed: $error');
    } finally {
      if (mounted) setState(() => _testing = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return RefreshableList(
      children: [
        InfoCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('Server Configuration', style: Theme.of(context).textTheme.titleLarge),
              const SizedBox(height: 8),
              const Text('Use your Launchpad HTTPS address on a phone. Use HTTP for local development on loopback or the Android emulator host.'),
              const SizedBox(height: 14),
              TextField(
                controller: _controller,
                keyboardType: TextInputType.url,
                decoration: const InputDecoration(
                  labelText: 'Launchpad API base URL',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _tokenController,
                obscureText: true,
                enableSuggestions: false,
                autocorrect: false,
                decoration: const InputDecoration(labelText: 'API token (kept in memory)'),
              ),
              const SizedBox(height: 12),
              FilledButton.icon(
                onPressed: _testing ? null : _saveAndTest,
                icon: _testing ? const SizedBox.square(dimension: 18, child: CircularProgressIndicator(strokeWidth: 2)) : const Icon(Icons.wifi_tethering_rounded),
                label: const Text('Save and test'),
              ),
              if (_message != null) Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(_message!),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class LaunchpadApi {
  String baseUrl = 'http://127.0.0.1:8080';
  String token = '';
  Map<String, String> get authHeaders => {'Authorization': 'Bearer $token'};

  Future<void> load() async {
    final prefs = await SharedPreferences.getInstance();
    final saved = prefs.getString('server_url');
    try {
      baseUrl = _serverOrigin(saved ?? _defaultBaseUrl());
    } on FormatException {
      baseUrl = 'http://127.0.0.1:8080';
    }
  }

  String _defaultBaseUrl() {
    final current = Uri.base;
    if (current.scheme == 'http' || current.scheme == 'https') {
      return '${current.scheme}://${current.authority}';
    }
    return baseUrl;
  }

  String _serverOrigin(String value) {
    final uri = Uri.tryParse(value);
    if (uri == null || uri.host.isEmpty || uri.userInfo.isNotEmpty ||
        (uri.path.isNotEmpty && uri.path != '/') || uri.hasQuery || uri.hasFragment) {
      throw const FormatException('Enter a Launchpad server origin.');
    }
    const localHosts = {'127.0.0.1', '::1', 'localhost', '10.0.2.2'};
    if (uri.scheme != 'https' && !(uri.scheme == 'http' && localHosts.contains(uri.host))) {
      throw const FormatException('Use HTTPS to connect to a remote Launchpad host.');
    }
    return uri.origin;
  }

  Future<void> setBaseUrl(String value) async {
    final origin = _serverOrigin(value);
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString('server_url', origin);
    if (origin != baseUrl) token = '';
    baseUrl = origin;
  }

  Future<Map<String, dynamic>> getStatus() => _get('/api/status');

  Future<Map<String, dynamic>> getLatestAudit() => _get('/api/audit/latest');

  Future<Map<String, dynamic>> getPolicyStatus({bool checkLlm = false}) {
    return _get('/api/policy/status${checkLlm ? '?check_llm=true' : ''}');
  }

  Future<Map<String, dynamic>> chat(String message) {
    return _postJson('/api/chat', {'message': message});
  }

  Future<Map<String, dynamic>> ghostFile(String fileName, List<int> bytes) async {
    final request = http.MultipartRequest('POST', Uri.parse('$baseUrl/api/vision/ghost'))
      ..followRedirects = false;
    request.headers.addAll(authHeaders);
    request.files.add(http.MultipartFile.fromBytes('file', bytes, filename: fileName));
    final streamed = await request.send().timeout(const Duration(seconds: 90));
    final response = await http.Response.fromStream(streamed);
    return _decode(response);
  }

  Future<http.Response> getPreview(String path) async {
    if (!RegExp(r'^/ghosted_outputs/[A-Za-z0-9_.-]+\.redacted\.png$').hasMatch(path)) {
      throw const FormatException('Invalid preview path.');
    }
    return _request('GET', path).timeout(const Duration(seconds: 45));
  }

  Future<http.Response> _request(String method, String path, {Map<String, dynamic>? body}) async {
    final client = http.Client();
    try {
      final request = http.Request(method, Uri.parse('$baseUrl$path'))
        ..followRedirects = false
        ..headers.addAll(authHeaders);
      if (body != null) {
        request.headers['Content-Type'] = 'application/json';
        request.body = jsonEncode(body);
      }
      return await http.Response.fromStream(await client.send(request));
    } finally {
      client.close();
    }
  }

  Future<Map<String, dynamic>> _get(String path) async {
    return _decode(await _request('GET', path).timeout(const Duration(seconds: 45)));
  }

  Future<Map<String, dynamic>> _postJson(String path, Map<String, dynamic> body) async {
    return _decode(await _request('POST', path, body: body).timeout(const Duration(seconds: 90)));
  }

  Map<String, dynamic> _decode(http.Response response) {
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw Exception('HTTP ${response.statusCode}: ${response.body}');
    }
    final decoded = jsonDecode(response.body);
    if (decoded is Map<String, dynamic>) return decoded;
    throw Exception('Unexpected response shape');
  }
}

class HeroPanel extends StatelessWidget {
  const HeroPanel({
    required this.riskScore,
    required this.auditCount,
    required this.vaultFiles,
    required this.policyDocs,
    super.key,
  });

  final Object riskScore;
  final Object auditCount;
  final Object vaultFiles;
  final Object policyDocs;

  @override
  Widget build(BuildContext context) {
    return InfoCard(
      color: const Color(0xff16201d),
      child: DefaultTextStyle(
        style: const TextStyle(color: Colors.white),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('Launchpad', style: TextStyle(fontSize: 28, fontWeight: FontWeight.w800)),
            const SizedBox(height: 8),
            const Text('Australian AI policy RAG, prompt firewall, and PII ghosting.'),
            const SizedBox(height: 18),
            Row(
              children: [
                Expanded(child: Metric(label: 'Risk', value: '$riskScore')),
                Expanded(child: Metric(label: 'Audits', value: '$auditCount')),
                Expanded(child: Metric(label: 'Vault', value: '$vaultFiles')),
                Expanded(child: Metric(label: 'Policies', value: '$policyDocs')),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class WorkflowTile extends StatelessWidget {
  const WorkflowTile({required this.workflow, super.key});

  final Map<String, dynamic> workflow;

  @override
  Widget build(BuildContext context) {
    return InfoCard(
      child: Row(
        children: [
          Icon(_workflowIcon('${workflow['id']}'), size: 28),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('${workflow['title']}', style: Theme.of(context).textTheme.titleMedium),
                Text('${workflow['description']}'),
              ],
            ),
          ),
          StatusChip(label: '${workflow['status']}', tone: '${workflow['tone']}'),
        ],
      ),
    );
  }

  IconData _workflowIcon(String id) {
    return switch (id) {
      'ghost_vision' => Icons.visibility_rounded,
      'prompt_firewall' => Icons.shield_rounded,
      'audit_trail' => Icons.receipt_long_rounded,
      _ => Icons.hub_rounded,
    };
  }
}

class SourceTile extends StatelessWidget {
  const SourceTile({required this.source, super.key});

  final Map<String, dynamic> source;

  @override
  Widget build(BuildContext context) {
    return InfoCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('${source['title']}', style: Theme.of(context).textTheme.titleMedium),
          const SizedBox(height: 4),
          Text('${source['publisher'] ?? source['source_type'] ?? ''}'),
          const SizedBox(height: 4),
          Text('${source['uri']}', style: const TextStyle(fontSize: 12)),
        ],
      ),
    );
  }
}

class ChatBubble extends StatelessWidget {
  const ChatBubble({required this.message, super.key});

  final ChatMessage message;

  @override
  Widget build(BuildContext context) {
    return Align(
      alignment: message.user ? Alignment.centerRight : Alignment.centerLeft,
      child: Container(
        constraints: const BoxConstraints(maxWidth: 620),
        margin: const EdgeInsets.symmetric(vertical: 6),
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: message.user ? const Color(0xffdcefed) : Colors.white,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: const Color(0xffd9e1dc)),
        ),
        child: Text(message.text),
      ),
    );
  }
}

class ChatMessage {
  ChatMessage(this.user, this.text);
  final bool user;
  final String text;
}

class RefreshableList extends StatelessWidget {
  const RefreshableList({required this.children, super.key});

  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        for (final child in children) ...[
          child,
          const SizedBox(height: 10),
        ],
      ],
    );
  }
}

class InfoCard extends StatelessWidget {
  const InfoCard({required this.child, this.color, super.key});

  final Widget child;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    return Card(
      color: color ?? Colors.white,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: child,
      ),
    );
  }
}

class StatusChip extends StatelessWidget {
  const StatusChip({required this.label, required this.tone, super.key});

  final String label;
  final String tone;

  @override
  Widget build(BuildContext context) {
    final color = switch (tone) {
      'blocked' => const Color(0xffb43d33),
      'ghosted' => const Color(0xffbd7a18),
      'local' => const Color(0xff2d5d9f),
      _ => const Color(0xff24724d),
    };
    return Chip(
      label: Text(label, style: TextStyle(color: color, fontWeight: FontWeight.w700)),
      backgroundColor: color.withValues(alpha: 0.12),
      side: BorderSide(color: color.withValues(alpha: 0.3)),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
    );
  }
}

class Metric extends StatelessWidget {
  const Metric({required this.label, required this.value, super.key});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(label.toUpperCase(), style: const TextStyle(fontSize: 11, color: Color(0xffb8cec6))),
        Text(value, style: const TextStyle(fontSize: 24, fontWeight: FontWeight.w800)),
      ],
    );
  }
}

class KeyValue extends StatelessWidget {
  const KeyValue(this.label, this.value, {super.key});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(width: 118, child: Text(label, style: const TextStyle(color: Color(0xff5c6965)))),
          Expanded(child: Text(value, style: const TextStyle(fontWeight: FontWeight.w600))),
        ],
      ),
    );
  }
}

class SectionTitle extends StatelessWidget {
  const SectionTitle(this.text, {super.key});

  final String text;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(top: 10, bottom: 2),
      child: Text(text, style: Theme.of(context).textTheme.titleLarge),
    );
  }
}

class CodeBox extends StatelessWidget {
  const CodeBox(this.text, {super.key});

  final String text;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: const Color(0xff101816),
        borderRadius: BorderRadius.circular(8),
      ),
      child: SelectableText(text, style: const TextStyle(color: Color(0xffd9f0e9), fontFamily: 'monospace')),
    );
  }
}

class RedactedImagePreview extends StatelessWidget {
  const RedactedImagePreview({required this.response, super.key});

  final Future<http.Response> response;

  @override
  Widget build(BuildContext context) {
    return InfoCard(
      child: ClipRRect(
        borderRadius: BorderRadius.circular(8),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: 180, maxHeight: 520),
          child: Container(
            width: double.infinity,
            color: const Color(0xff101816),
            child: FutureBuilder<http.Response>(
              future: response,
              builder: (context, snapshot) {
                if (snapshot.hasError) {
                  return const Text('Protected preview unavailable.');
                }
                if (!snapshot.hasData) {
                  return const SizedBox(height: 220, child: Center(child: CircularProgressIndicator()));
                }
                final response = snapshot.data!;
                if (response.statusCode != 200 ||
                    response.headers['content-type']?.split(';').first != 'image/png') {
                  return const Text('Protected preview unavailable.');
                }
                return Image.memory(response.bodyBytes, fit: BoxFit.contain);
              },
            ),
          ),
        ),
      ),
    );
  }
}

class ErrorCard extends StatelessWidget {
  const ErrorCard(this.message, {super.key});

  final String message;

  @override
  Widget build(BuildContext context) {
    return InfoCard(
      child: Text(message, style: const TextStyle(color: Color(0xffb43d33))),
    );
  }
}

class CenterPad extends StatelessWidget {
  const CenterPad({required this.child, super.key});

  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Center(
      child: Padding(padding: const EdgeInsets.all(24), child: child),
    );
  }
}

Map<String, dynamic> mapOf(Object? value) {
  if (value is Map<String, dynamic>) return value;
  if (value is Map) return value.map((key, val) => MapEntry('$key', val));
  return <String, dynamic>{};
}

List<Map<String, dynamic>> listOfMaps(Object? value) {
  if (value is! List) return <Map<String, dynamic>>[];
  return value.map(mapOf).toList();
}
