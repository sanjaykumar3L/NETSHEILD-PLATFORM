import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:capstone/ui/screens/limitations_screen.dart';

void main() {
  Widget buildTestableWidget(Widget child) {
    return MaterialApp(
      home: child,
    );
  }

  group('LimitationsScreen Widget Tests (M15)', () {
    testWidgets('LimitationsScreen shows in-memory threat feed bound', (tester) async {
      tester.view.physicalSize = const Size(1200, 3200);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);

      await tester.pumpWidget(buildTestableWidget(const LimitationsScreen()));
      await tester.pumpAndSettle();

      expect(find.textContaining('100 in-memory entries'), findsOneWidget);
    });

    testWidgets('LimitationsScreen shows port canary collision limitation', (tester) async {
      tester.view.physicalSize = const Size(1200, 3200);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);

      await tester.pumpWidget(buildTestableWidget(const LimitationsScreen()));
      await tester.pumpAndSettle();

      expect(find.textContaining('Automatic mode assigns'), findsOneWidget);
    });

    testWidgets('LimitationsScreen shows NetworkBaselineManager persistence limitation', (tester) async {
      tester.view.physicalSize = const Size(1200, 3200);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.resetPhysicalSize);

      await tester.pumpWidget(buildTestableWidget(const LimitationsScreen()));
      await tester.pumpAndSettle();

      expect(find.textContaining('Process-restart persistence'), findsOneWidget);
    });
  });
}
