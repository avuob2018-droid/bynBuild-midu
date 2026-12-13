import 'package:flutter_test/flutter_test.dart';
import 'package:purchase_scanner_x/main.dart';

void main() {
  testWidgets('shows Arabic dashboard', (tester) async {
    await tester.pumpWidget(const PurchaseScannerApp());
    expect(find.text('كاشف الشراء'), findsOneWidget);
    expect(find.text('اختر ملف APK أو XAPK أو APKS'), findsOneWidget);
  });
}
