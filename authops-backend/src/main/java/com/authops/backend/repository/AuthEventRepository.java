package com.authops.backend.repository;

import com.authops.backend.model.AuthEvent;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.time.Instant;
import java.util.UUID;

public interface AuthEventRepository extends JpaRepository<AuthEvent, UUID>, JpaSpecificationExecutor<AuthEvent> {

    Page<AuthEvent> findByRealm(String realm, Pageable pageable);

    Page<AuthEvent> findByStatus(String status, Pageable pageable);

    Page<AuthEvent> findByUsername(String username, Pageable pageable);

    Page<AuthEvent> findByIpAddress(String ipAddress, Pageable pageable);

    Page<AuthEvent> findByEventTimestampBetween(Instant startTime, Instant endTime, Pageable pageable);

    boolean existsByExternalEventId(UUID externalEventId);
}
