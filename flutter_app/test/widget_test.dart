import 'package:flutter_test/flutter_test.dart';

import 'package:launchpad_demo/main.dart';

void main() {
  testWidgets('Launchpad app renders shell', (WidgetTester tester) async {
    await tester.pumpWidget(const LaunchpadApp());
    expect(find.text('Command'), findsOneWidget);
    expect(find.text('Center'), findsOneWidget);
    expect(find.text('Server'), findsOneWidget);
  });
}
