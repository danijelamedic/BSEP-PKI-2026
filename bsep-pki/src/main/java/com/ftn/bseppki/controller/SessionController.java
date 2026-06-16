package com.ftn.bseppki.controller;

import com.ftn.bseppki.dto.SessionResponse;
import com.ftn.bseppki.service.JwtService;
import com.ftn.bseppki.service.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/sessions")
@RequiredArgsConstructor
public class SessionController {

    private final SessionService sessionService;
    private final JwtService jwtService;

    @GetMapping
    public ResponseEntity<List<SessionResponse>> getActiveSessions(
            Authentication authentication,
            HttpServletRequest request) {
        String currentJti = extractJti(request);
        return ResponseEntity.ok(
                sessionService.getActiveSessions(authentication.getName(), currentJti));
    }

    @DeleteMapping("/{sessionId}")
    public ResponseEntity<Map<String, String>> revokeSession(
            @PathVariable Long sessionId,
            Authentication authentication,
            HttpServletRequest request) {
        String currentJti = extractJti(request);
        sessionService.revokeSession(sessionId, authentication.getName(), currentJti);
        return ResponseEntity.ok(Map.of("message", "Sesija je uspešno opozvana"));
    }

    @DeleteMapping("/others")
    public ResponseEntity<Map<String, String>> revokeAllOtherSessions(
            Authentication authentication,
            HttpServletRequest request) {
        String currentJti = extractJti(request);
        sessionService.revokeAllOtherSessions(authentication.getName(), currentJti);
        return ResponseEntity.ok(Map.of("message", "Sve ostale sesije su opozvane"));
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(HttpServletRequest request) {
        String currentJti = extractJti(request);
        if (currentJti != null) {
            sessionService.revokeByJti(currentJti);
        }
        return ResponseEntity.ok(Map.of("message", "Odjavljeni ste sa ovog uređaja"));
    }

    private String extractJti(HttpServletRequest request) {
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return jwtService.extractJti(authHeader.substring(7));
        }
        return null;
    }
}