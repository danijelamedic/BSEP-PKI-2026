package com.ftn.bseppki.service;

import com.ftn.bseppki.dto.SessionResponse;
import com.ftn.bseppki.model.ActiveSession;
import com.ftn.bseppki.model.User;
import com.ftn.bseppki.repository.ActiveSessionRepository;
import com.ftn.bseppki.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

@Service
@RequiredArgsConstructor
public class SessionService {

    private final ActiveSessionRepository sessionRepository;
    private final UserRepository userRepository;
    private final AuditLogService auditLogService;

    @Transactional
    public ActiveSession createSession(User user, String jti, String ipAddress,
                                       String userAgent, LocalDateTime expiresAt) {
        ActiveSession session = new ActiveSession();
        session.setJti(jti);
        session.setUser(user);
        session.setIpAddress(ipAddress);
        session.setUserAgent(userAgent);
        session.setDeviceInfo(parseDeviceInfo(userAgent));
        session.setLastActivity(LocalDateTime.now());
        session.setExpiresAt(expiresAt);
        return sessionRepository.save(session);
    }

    @Transactional(readOnly = true)
    public List<SessionResponse> getActiveSessions(String email, String currentJti) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        return sessionRepository
                .findByUserIdAndRevokedFalseOrderByLastActivityDesc(user.getId())
                .stream()
                .filter(s -> s.getExpiresAt().isAfter(LocalDateTime.now()))
                .map(s -> toResponse(s, currentJti))
                .toList();
    }

    @Transactional
    public void revokeSession(Long sessionId, String requesterEmail, String currentJti) {
        User user = userRepository.findByEmail(requesterEmail)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        ActiveSession session = sessionRepository.findById(sessionId)
                .orElseThrow(() -> new RuntimeException("Sesija nije pronađena"));

        if (!session.getUser().getId().equals(user.getId())) {
            throw new RuntimeException("Nemate pravo da opozovete ovu sesiju");
        }

        if (session.getJti().equals(currentJti)) {
            throw new RuntimeException("Ne možete opozvati trenutnu sesiju ovim endpointom. Koristite logout.");
        }

        session.setRevoked(true);
        sessionRepository.save(session);

        auditLogService.log("REVOKE_SESSION", requesterEmail, "SUCCESS",
                "SessionId=" + sessionId + ", IP=" + session.getIpAddress());
    }

    @Transactional
    public void revokeAllOtherSessions(String email, String currentJti) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("Korisnik nije pronađen"));

        int count = sessionRepository.revokeAllOtherSessions(user.getId(), currentJti);
        auditLogService.log("REVOKE_ALL_OTHER_SESSIONS", email, "SUCCESS",
                "Revoked " + count + " sessions");
    }

    @Transactional
    public void updateLastActivity(String jti) {
        sessionRepository.findByJti(jti).ifPresent(session -> {
            session.setLastActivity(LocalDateTime.now());
            sessionRepository.save(session);
        });
    }

    @Transactional
    public boolean isSessionValid(String jti) {
        return sessionRepository.findByJti(jti)
                .map(s -> !s.isRevoked() && s.getExpiresAt().isAfter(LocalDateTime.now()))
                .orElse(false);
    }

    @Transactional
    public void revokeByJti(String jti) {
        sessionRepository.findByJti(jti).ifPresent(session -> {
            session.setRevoked(true);
            sessionRepository.save(session);
        });
    }

    @Scheduled(fixedDelay = 3600000)
    @Transactional
    public void cleanupExpiredSessions() {
        int deleted = sessionRepository.deleteExpiredSessions(LocalDateTime.now());
        if (deleted > 0) {
            auditLogService.log("CLEANUP_SESSIONS", "SYSTEM", "SUCCESS",
                    "Deleted " + deleted + " expired sessions");
        }
    }

    private SessionResponse toResponse(ActiveSession session, String currentJti) {
        SessionResponse dto = new SessionResponse();
        dto.setId(session.getId());
        dto.setJti(session.getJti());
        dto.setIpAddress(session.getIpAddress());
        dto.setUserAgent(session.getUserAgent());
        dto.setDeviceInfo(session.getDeviceInfo());
        dto.setLastActivity(session.getLastActivity());
        dto.setCreatedAt(session.getCreatedAt());
        dto.setExpiresAt(session.getExpiresAt());
        dto.setCurrent(session.getJti().equals(currentJti));
        return dto;
    }

    private String parseDeviceInfo(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) return "Nepoznat uređaj";

        String ua = userAgent.toLowerCase();
        String browser;
        String os;

        if (ua.contains("edg/"))          browser = "Edge";
        else if (ua.contains("opr/") || ua.contains("opera")) browser = "Opera";
        else if (ua.contains("chrome"))   browser = "Chrome";
        else if (ua.contains("firefox"))  browser = "Firefox";
        else if (ua.contains("safari"))   browser = "Safari";
        else                              browser = "Pretraživač";

        if (ua.contains("windows"))       os = "Windows";
        else if (ua.contains("mac os"))   os = "macOS";
        else if (ua.contains("linux"))    os = "Linux";
        else if (ua.contains("android"))  os = "Android";
        else if (ua.contains("iphone") || ua.contains("ipad")) os = "iOS";
        else                              os = "Nepoznat OS";

        return browser + " on " + os;
    }
}