package ua.kpi.comsys.streams;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

// SEPARATE_THREAD: тест завершиться з помилкою, навіть якщо потік зациклиться
@Timeout(value = 2, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class SecurityLogAnalyzerTest {

    private static final LocalDateTime START = LocalDateTime.of(2026, 11, 1, 12, 0);

    private final SecurityLogAnalyzer analyzer = new SecurityLogAnalyzer();

    private static SecurityLog log(String ip, String severity) {
        return new SecurityLog(ip, severity, "login attempt", START);
    }

    private static Stream<SecurityLog> logsFrom(String... ips) {
        return Stream.of(ips).map(ip -> log(ip, "INFO"));
    }

    @Test
    void findsFirstCriticalEventInInfiniteStream() {
        Stream<SecurityLog> logs = Stream.iterate(1, i -> i + 1)
                .map(i -> log("10.0.0." + i, i % 5 == 0 ? "CRITICAL" : "INFO"));

        Optional<String> ip = analyzer.findFirstCriticalEvent(logs).map(SecurityLog::ipAddress);

        assertEquals(Optional.of("10.0.0.5"), ip);
    }

    @Test
    void returnsEmptyWhenThereIsNoCriticalEvent() {
        Stream<SecurityLog> logs = Stream.of(log("10.0.0.1", "INFO"), log("10.0.0.2", "WARNING"));

        assertTrue(analyzer.findFirstCriticalEvent(logs).isEmpty());
    }

    @Test
    void returnsEmptyForEmptyStream() {
        assertTrue(analyzer.findFirstCriticalEvent(Stream.empty()).isEmpty());
    }

    @Test
    void takesLogsOnlyBeforeDeadline() {
        Stream<SecurityLog> logs = Stream.iterate(START, time -> time.plusMinutes(1))
                .map(time -> new SecurityLog("10.0.0.1", "INFO", "ping", time));

        List<SecurityLog> result = analyzer.getLogsBeforeDeadline(logs, START.plusMinutes(3));

        // подія, що збігається з дедлайном, не входить
        assertEquals(3, result.size());
        assertEquals(START.plusMinutes(2), result.getLast().timestamp());
    }

    @Test
    void returnsEmptyListWhenDeadlineHasAlreadyCome() {
        Stream<SecurityLog> logs = Stream.generate(() -> log("10.0.0.1", "INFO"));

        assertEquals(List.of(), analyzer.getLogsBeforeDeadline(logs, START));
    }

    @Test
    void detectsBurstInInfiniteStream() {
        Stream<SecurityLog> logs = Stream.generate(() -> log("10.0.0.7", "INFO"));

        assertEquals(List.of("10.0.0.7"), analyzer.detectIpBursts(logs, 3, 1));
    }

    @Test
    void ignoresSeriesInterruptedByAnotherIp() {
        Stream<SecurityLog> logs = logsFrom("A", "A", "B", "A", "A");

        assertEquals(List.of(), analyzer.detectIpBursts(logs, 3, 5));
    }

    @Test
    void stopsAfterRequestedNumberOfIps() {
        // нескінченно повторюється A A B B C C
        String[] pattern = {"A", "A", "B", "B", "C", "C"};
        Stream<SecurityLog> logs = Stream.iterate(0, i -> i + 1)
                .map(i -> log(pattern[i % pattern.length], "INFO"));

        assertEquals(List.of("A", "B"), analyzer.detectIpBursts(logs, 2, 2));
    }

    @Test
    void reportsEachIpOnce() {
        Stream<SecurityLog> logs = logsFrom("A", "A", "B", "A", "A", "C", "C");

        assertEquals(List.of("A", "C"), analyzer.detectIpBursts(logs, 2, 5));
    }

    @Test
    void thresholdOfOneReportsEveryNewIp() {
        Stream<SecurityLog> logs = logsFrom("A", "B", "A");

        assertEquals(List.of("A", "B"), analyzer.detectIpBursts(logs, 1, 5));
    }

    @Test
    void throwsWhenStreamIsNull() {
        assertThrows(IllegalArgumentException.class,
                () -> analyzer.findFirstCriticalEvent(null));
        assertThrows(IllegalArgumentException.class,
                () -> analyzer.getLogsBeforeDeadline(null, START));
        assertThrows(IllegalArgumentException.class,
                () -> analyzer.detectIpBursts(null, 3, 1));
    }

    @Test
    void throwsWhenDeadlineIsNull() {
        assertThrows(IllegalArgumentException.class,
                () -> analyzer.getLogsBeforeDeadline(Stream.empty(), null));
    }

    @Test
    void throwsWhenParametersAreNotPositive() {
        assertThrows(IllegalArgumentException.class,
                () -> analyzer.detectIpBursts(Stream.empty(), 0, 1));
        assertThrows(IllegalArgumentException.class,
                () -> analyzer.detectIpBursts(Stream.empty(), 3, 0));
        assertThrows(IllegalArgumentException.class,
                () -> analyzer.detectIpBursts(Stream.empty(), -1, 1));
    }
}
