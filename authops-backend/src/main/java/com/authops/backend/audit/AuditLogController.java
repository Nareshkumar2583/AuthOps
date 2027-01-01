package com.authops.backend.audit;

import com.authops.backend.dto.PagedResponse;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/audit-logs")
public class AuditLogController {

    private final AuditService auditService;

    public AuditLogController(AuditService auditService) {
        this.auditService = auditService;
    }

    @GetMapping
    public ResponseEntity<PagedResponse<AuditLogResponse>> listAuditLogs(
            @PageableDefault(size = 20, sort = "createdAt", direction = Sort.Direction.DESC) Pageable pageable) {
        Page<AuditLogResponse> page = auditService.findAll(pageable)
                .map(log -> new AuditLogResponse(
                        log.getId(),
                        log.getAction(),
                        log.getActorId(),
                        log.getTargetResource(),
                        log.getResult(),
                        log.getDetails(),
                        log.getCreatedAt()));
        return ResponseEntity.ok(PagedResponse.from(page));
    }

    public record AuditLogResponse(
            UUID id,
            String action,
            String actorId,
            String targetResource,
            String result,
            String details,
            Instant createdAt) {
    }
}
