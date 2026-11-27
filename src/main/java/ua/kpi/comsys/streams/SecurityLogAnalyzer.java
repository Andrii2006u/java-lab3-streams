package ua.kpi.comsys.streams;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

/** Аналіз потоку безпекових подій. */
public class SecurityLogAnalyzer {

    /** Перша подія з рівнем CRITICAL. */
    public Optional<SecurityLog> findFirstCriticalEvent(Stream<SecurityLog> stream) {
        if (stream == null) {
            throw new IllegalArgumentException("stream cannot be null");
        }
        return stream
                .filter(log -> "CRITICAL".equals(log.severityLevel()))
                .findFirst();
    }

    /** Події, що йдуть у потоці до настання дедлайну. */
    public List<SecurityLog> getLogsBeforeDeadline(Stream<SecurityLog> stream,
                                                   LocalDateTime deadline) {
        if (stream == null || deadline == null) {
            throw new IllegalArgumentException("stream and deadline cannot be null");
        }
        return stream
                .takeWhile(log -> log.timestamp().isBefore(deadline))
                .toList();
    }
}
