package ua.kpi.comsys.streams;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.stream.Gatherer;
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

    /** IP-адреси, від яких надійшло щонайменше burstThreshold подій поспіль. */
    public List<String> detectIpBursts(Stream<SecurityLog> stream, int burstThreshold,
                                       int maxIpsToReport) {
        if (stream == null) {
            throw new IllegalArgumentException("stream cannot be null");
        }
        if (burstThreshold <= 0 || maxIpsToReport <= 0) {
            throw new IllegalArgumentException(
                    "burstThreshold and maxIpsToReport must be greater than 0");
        }
        return stream
                .gather(ipBursts(burstThreshold))
                .distinct()
                .limit(maxIpsToReport)
                .toList();
    }

    private static Gatherer<SecurityLog, ?, String> ipBursts(int threshold) {
        // Стан: IP поточної серії та її довжина
        class Series {
            private String ip;
            private int length;
        }
        return Gatherer.ofSequential(
                Series::new,
                (series, log, downstream) -> {
                    if (log.ipAddress().equals(series.ip)) {
                        series.length++;
                    } else {
                        series.ip = log.ipAddress();
                        series.length = 1;
                    }
                    // Рівність, а не >=, щоб одна серія потрапила у звіт один раз
                    if (series.length == threshold) {
                        return downstream.push(series.ip);
                    }
                    return true;
                });
    }
}
