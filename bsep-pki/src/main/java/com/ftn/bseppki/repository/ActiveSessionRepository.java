package com.ftn.bseppki.repository;

import com.ftn.bseppki.model.ActiveSession;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Repository
public interface ActiveSessionRepository extends JpaRepository<ActiveSession, Long> {

    Optional<ActiveSession> findByJti(String jti);

    List<ActiveSession> findByUserIdAndRevokedFalseOrderByLastActivityDesc(Long userId);

    @Modifying
    @Query("UPDATE ActiveSession s SET s.revoked = true WHERE s.user.id = :userId AND s.jti != :currentJti AND s.revoked = false")
    int revokeAllOtherSessions(@Param("userId") Long userId, @Param("currentJti") String currentJti);

    @Modifying
    @Query("DELETE FROM ActiveSession s WHERE s.expiresAt < :now")
    int deleteExpiredSessions(@Param("now") LocalDateTime now);
}