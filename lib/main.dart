
import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

void main() => runApp(const PurchaseScannerApp());

const bg = Color(0xFF080D18);
const panel = Color(0xFF111A2B);
const blue = Color(0xFF4C91FF);
const gold = Color(0xFFE8B84D);

class PurchaseScannerApp extends StatelessWidget {
  const PurchaseScannerApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'كاشف الشراء',
      theme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: bg,
        colorScheme: ColorScheme.fromSeed(seedColor: blue, brightness: Brightness.dark),
        useMaterial3: true,
        fontFamily: 'Roboto',
      ),
      home: const DashboardPage(),
    );
  }
}

class ScanReport {
  ScanReport({
    required this.fileName,
    required this.sha256,
    required this.dexFiles,
    required this.stringsCount,
    required this.purchaseHits,
    required this.countryHits,
    required this.notes,
  });
  final String fileName;
  final String sha256;
  final int dexFiles;
  final int stringsCount;
  final List<String> purchaseHits;
  final List<String> countryHits;
  final List<String> notes;
}

class ScannerService {
  static const purchaseTerms = <String>[
    'billingclient', 'com.android.billingclient', 'purchase',
    'purchasetoken', 'purchasehistory', 'subscription',
    'issubscribed', 'is_purchased', 'productdetails',
    'acknowledgepurchase', 'consumeasync', 'querypurchases',
    'inapp', 'subs', 'premium', 'isclaimed', 'istransaction',
  ];

  static const countryCodes = <String, String>{
    'US': 'الولايات المتحدة', 'GB': 'المملكة المتحدة',
    'SA': 'السعودية', 'AE': 'الإمارات', 'YE': 'اليمن',
    'EG': 'مصر', 'TR': 'تركيا', 'IN': 'الهند',
    'DE': 'ألمانيا', 'FR': 'فرنسا', 'JP': 'اليابان',
    'BR': 'البرازيل', 'CA': 'كندا', 'AU': 'أستراليا',
  };

  Future<ScanReport> scan(String name, Uint8List bytes) async {
    final digest = sha256.convert(bytes).toString();
    final lower = name.toLowerCase();
    if (!(lower.endsWith('.apk') || lower.endsWith('.xapk') || lower.endsWith('.apks'))) {
      throw const FormatException('اختر ملف APK أو XAPK أو APKS.');
    }

    final archive = ZipDecoder().decodeBytes(bytes, verify: false);
    final dexEntries = <ArchiveFile>[];
    final notes = <String>[];
    for (final entry in archive.files) {
      if (!entry.isFile) continue;
      final path = entry.name.toLowerCase();
      if (RegExp(r'(^|/)classes\d*\.dex$').hasMatch(path)) {
        dexEntries.add(entry);
      } else if (path.endsWith('.apk') && (lower.endsWith('.xapk') || lower.endsWith('.apks'))) {
        try {
          final nestedContent = entry.content;
          if (nestedContent is! List<int>) {
            notes.add('محتوى الحزمة الفرعية غير قابل للقراءة: ${entry.name}');
            continue;
          }
          final nested = ZipDecoder().decodeBytes(nestedContent, verify: false);
          for (final inner in nested.files) {
            if (inner.isFile && RegExp(r'(^|/)classes\d*\.dex$').hasMatch(inner.name.toLowerCase())) {
              dexEntries.add(inner);
            }
          }
        } catch (_) {
          notes.add('تعذر قراءة حزمة فرعية: ${entry.name}');
        }
      }
    }

    final allText = StringBuffer();
    for (final dex in dexEntries) {
      final dexContent = dex.content;
      if (dexContent is! List<int>) {
        notes.add('تعذر قراءة محتوى ملف DEX: ${dex.name}');
        continue;
      }
      allText.write(_extractStrings(dexContent));
      allText.write('\n');
    }
    final text = allText.toString().toLowerCase();
    final found = purchaseTerms.where((term) => text.contains(term)).toList();
    final countryFound = <String>[];
    for (final entry in countryCodes.entries) {
      final pattern = RegExp(r'(?<![a-z0-9])' + entry.key.toLowerCase() + r'(?![a-z0-9])');
      if (pattern.hasMatch(text)) countryFound.add('${entry.key} — ${entry.value}');
    }
    if (dexEntries.isEmpty) notes.add('لم يتم العثور على ملفات DEX داخل الحزمة.');
    notes.add('عدد ملفات DEX لا يساوي عدد الدوال؛ عدّ الدوال يتطلب محلل DEX متخصصاً.');
    notes.add('رموز الدول قد تظهر في سياقات غير مرتبطة بالشراء، ولا تثبت إتاحة الشراء في تلك الدولة.');
    return ScanReport(
      fileName: name,
      sha256: digest,
      dexFiles: dexEntries.length,
      stringsCount: RegExp(r'[\x20-\x7E]{4,}').allMatches(allText.toString()).length,
      purchaseHits: found,
      countryHits: countryFound,
      notes: notes,
    );
  }

  String _extractStrings(List<int> data) {
    final output = StringBuffer();
    var run = <int>[];
    void flush() {
      if (run.length >= 4) {
        output.write(utf8.decode(run, allowMalformed: true));
        output.write('\n');
      }
      run = <int>[];
    }
    for (final byte in data) {
      if (byte >= 32 && byte <= 126) {
        run.add(byte);
      } else {
        flush();
      }
    }
    flush();
    return output.toString();
  }
}

class DashboardPage extends StatefulWidget {
  const DashboardPage({super.key});
  @override
  State<DashboardPage> createState() => _DashboardPageState();
}

class _DashboardPageState extends State<DashboardPage> {
  ScanReport? report;
  bool busy = false;
  String? error;
  int tab = 0;

  Future<void> chooseAndScan() async {
    setState(() { busy = true; error = null; });
    try {
      final picked = await FilePicker.platform.pickFiles(
        type: FileType.custom,
        allowedExtensions: ['apk', 'xapk', 'apks'],
        withData: true,
      );
      if (!mounted) return;
      if (picked == null || picked.files.isEmpty) {
        setState(() => busy = false);
        return;
      }
      final file = picked.files.single;
      final bytes = file.bytes;
      if (bytes == null) throw const FormatException('تعذر قراءة الملف المختار.');
      final result = await ScannerService().scan(file.name, bytes);
      if (!mounted) return;
      setState(() { report = result; busy = false; });
    } catch (e) {
      if (!mounted) return;
      setState(() { error = e.toString().replaceFirst('FormatException: ', ''); busy = false; });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Directionality(
      textDirection: TextDirection.rtl,
      child: Scaffold(
        body: SafeArea(
          child: CustomScrollView(
            slivers: [
              SliverPadding(
                padding: const EdgeInsets.fromLTRB(18, 18, 18, 12),
                sliver: SliverList(delegate: SliverChildListDelegate([
                  _header(),
                  const SizedBox(height: 22),
                  _uploadCard(),
                  const SizedBox(height: 18),
                  _tabs(),
                  const SizedBox(height: 18),
                  _stats(),
                  const SizedBox(height: 14),
                  if (error != null) _message(error!, isError: true),
                  if (report != null) ..._reportContent(),
                  if (report == null) _emptyState(),
                  const SizedBox(height: 24),
                ])),
              ),
            ],
          ),
        ),
        bottomNavigationBar: NavigationBar(
          backgroundColor: panel,
          selectedIndex: tab,
          onDestinationSelected: (v) => setState(() => tab = v),
          destinations: const [
            NavigationDestination(icon: Icon(Icons.dashboard_outlined), label: 'الرئيسية'),
            NavigationDestination(icon: Icon(Icons.shopping_bag_outlined), label: 'الشراء'),
            NavigationDestination(icon: Icon(Icons.public), label: 'الدول'),
            NavigationDestination(icon: Icon(Icons.description_outlined), label: 'التقارير'),
          ],
        ),
      ),
    );
  }

  Widget _header() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Row(children: [
        Container(
          width: 48, height: 48,
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(15),
            gradient: const LinearGradient(colors: [blue, Color(0xFF765BFF)]),
          ),
          child: const Icon(Icons.bolt, color: Colors.white, size: 30),
        ),
        const SizedBox(width: 12),
        const Expanded(child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('كاشف الشراء', style: TextStyle(fontSize: 23, fontWeight: FontWeight.w900)),
            Text('PURCHASE SCANNER X', style: TextStyle(color: blue, letterSpacing: 1.4, fontSize: 11)),
          ],
        )),
        const Icon(Icons.shield_outlined, color: gold, size: 27),
      ]),
      const SizedBox(height: 12),
      const Text('محرك تحليل مؤشرات الشراء والاشتراكات', style: TextStyle(color: Colors.white60, fontSize: 13)),
    ],
  );

  Widget _uploadCard() => InkWell(
    onTap: busy ? null : chooseAndScan,
    borderRadius: BorderRadius.circular(22),
    child: Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(vertical: 26, horizontal: 18),
      decoration: BoxDecoration(
        color: panel,
        borderRadius: BorderRadius.circular(22),
        border: Border.all(color: blue.withValues(alpha: .65), width: 1.2),
      ),
      child: Column(children: [
        Icon(busy ? Icons.hourglass_top : Icons.drive_folder_upload_outlined, color: blue, size: 42),
        const SizedBox(height: 12),
        Text(busy ? 'جارٍ تحليل الملف...' : 'اختر ملف APK أو XAPK أو APKS',
          style: const TextStyle(fontSize: 17, fontWeight: FontWeight.bold)),
        const SizedBox(height: 7),
        const Text('فحص ملفات DEX واستخراج مؤشرات الشراء', style: TextStyle(color: Colors.white54, fontSize: 12)),
        if (busy) const Padding(padding: EdgeInsets.only(top: 14), child: LinearProgressIndicator()),
      ]),
    ),
  );

  Widget _tabs() => Wrap(spacing: 8, runSpacing: 8, children: const [
    _ChipLabel('نظرة عامة', Icons.analytics_outlined, true),
    _ChipLabel('المشتريات', Icons.shopping_cart_outlined, false),
    _ChipLabel('الاشتراكات', Icons.autorenew, false),
    _ChipLabel('مؤشرات الدول', Icons.public, false),
  ]);

  Widget _stats() => GridView.count(
    crossAxisCount: 2, shrinkWrap: true, physics: const NeverScrollableScrollPhysics(),
    mainAxisSpacing: 10, crossAxisSpacing: 10, childAspectRatio: 2.0,
    children: [
      _stat('ملفات DEX', '${report?.dexFiles ?? 0}', Icons.data_object),
      _stat('مؤشرات الشراء', '${report?.purchaseHits.length ?? 0}', Icons.shopping_bag),
      _stat('مؤشرات الدول', '${report?.countryHits.length ?? 0}', Icons.public),
      _stat('النصوص المستخرجة', '${report?.stringsCount ?? 0}', Icons.text_fields),
    ],
  );

  Widget _stat(String title, String value, IconData icon) => Container(
    padding: const EdgeInsets.all(13),
    decoration: BoxDecoration(color: panel, borderRadius: BorderRadius.circular(16), border: Border.all(color: Colors.white10)),
    child: Column(crossAxisAlignment: CrossAxisAlignment.start, mainAxisAlignment: MainAxisAlignment.spaceBetween, children: [
      Row(children: [Icon(icon, color: blue, size: 17), const SizedBox(width: 7), Expanded(child: Text(title, style: const TextStyle(color: Colors.white60, fontSize: 11)))]),
      Text(value, style: const TextStyle(fontSize: 22, fontWeight: FontWeight.w900)),
    ]),
  );

  List<Widget> _reportContent() {
    final r = report!;
    return [
      _section('ملف التحليل', Icons.insert_drive_file, [
        _line('اسم الملف', r.fileName),
        _line('SHA-256', r.sha256, small: true),
      ]),
      _section('مؤشرات الشراء والاشتراكات', Icons.shopping_bag, r.purchaseHits.isEmpty
        ? [const Text('لم يتم العثور على مؤشرات نصية مطابقة.', style: TextStyle(color: Colors.white60))]
        : r.purchaseHits.map((e) => _resultTile(e, 'مؤشر نصي — يحتاج تحققاً من سياق الكود')).toList()),
      _section('رموز الدول المكتشفة', Icons.public, r.countryHits.isEmpty
        ? [const Text('لم يتم العثور على رموز الدول المحددة في نطاق الفحص.', style: TextStyle(color: Colors.white60))]
        : r.countryHits.map((e) => _resultTile(e, 'ظهور الرمز لا يثبت دعم الشراء في الدولة')).toList()),
      _section('ملاحظات وحدود الفحص', Icons.info_outline, r.notes.map((e) => Padding(
        padding: const EdgeInsets.only(bottom: 8),
        child: Text('• $e', style: const TextStyle(color: Colors.white70, height: 1.5)),
      )).toList()),
    ];
  }

  Widget _section(String title, IconData icon, List<Widget> children) => Container(
    margin: const EdgeInsets.only(top: 14),
    padding: const EdgeInsets.all(16),
    decoration: BoxDecoration(color: panel, borderRadius: BorderRadius.circular(18), border: Border.all(color: Colors.white12)),
    child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [Icon(icon, color: gold, size: 19), const SizedBox(width: 8), Expanded(child: Text(title, style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 15)))]),
      const Divider(color: Colors.white12, height: 22),
      ...children,
    ]),
  );

  Widget _line(String label, String value, {bool small = false}) => Padding(
    padding: const EdgeInsets.only(bottom: 8),
    child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text(label, style: const TextStyle(color: Colors.white54, fontSize: 11)),
      SelectableText(value, style: TextStyle(fontSize: small ? 10 : 13, color: Colors.white)),
    ]),
  );

  Widget _resultTile(String title, String subtitle) => ListTile(
    dense: true, contentPadding: EdgeInsets.zero,
    leading: const Icon(Icons.radar, color: blue),
    title: Text(title, style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 13)),
    subtitle: Text(subtitle, style: const TextStyle(color: Colors.white54, fontSize: 10)),
  );

  Widget _message(String text, {required bool isError}) => Container(
    padding: const EdgeInsets.all(12),
    decoration: BoxDecoration(color: isError ? Colors.red.withValues(alpha: .12) : panel, borderRadius: BorderRadius.circular(12)),
    child: Text(text, style: TextStyle(color: isError ? Colors.redAccent : Colors.white)),
  );

  Widget _emptyState() => _section('ابدأ التحليل', Icons.travel_explore, const [
    Text('اختر ملفاً من جهازك لبدء الفحص. لن تظهر إحصائيات أو نتائج قبل تحميل ملف حقيقي.',
      style: TextStyle(color: Colors.white60, height: 1.6)),
  ]);
}

class _ChipLabel extends StatelessWidget {
  const _ChipLabel(this.label, this.icon, this.active);
  final String label;
  final IconData icon;
  final bool active;
  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
    decoration: BoxDecoration(
      color: active ? blue.withValues(alpha: .16) : panel,
      borderRadius: BorderRadius.circular(13),
      border: Border.all(color: active ? blue : Colors.white12),
    ),
    child: Row(mainAxisSize: MainAxisSize.min, children: [
      Icon(icon, size: 15, color: active ? blue : Colors.white54),
      const SizedBox(width: 6),
      Text(label, style: TextStyle(fontSize: 11, color: active ? Colors.white : Colors.white70, fontWeight: FontWeight.w600)),
    ]),
  );
}
