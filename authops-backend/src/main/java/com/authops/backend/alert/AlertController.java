package com.authops.backend.alert;

import com.authops.backend.dto.PagedResponse;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/alerts")
public class AlertController {

    private final AlertService alertService;
    private final AlertMapper alertMapper;

    public AlertController(AlertService alertService, AlertMapper alertMapper) {
        this.alertService = alertService;
        this.alertMapper = alertMapper;
    }

    @GetMapping
    public ResponseEntity<PagedResponse<AlertResponse>> listAlerts(
            @RequestParam(required = false) AlertStatus status,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String realm,
            @RequestParam(required = false) String ruleId,
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String sourceIp,
            @RequestParam(required = false) Instant startTime,
            @RequestParam(required = false) Instant endTime,
            @PageableDefault(size = 20, sort = "lastSeenAt", direction = Sort.Direction.DESC) Pageable pageable) {
        Page<AlertResponse> page = alertService
                .findAlerts(status, severity, realm, ruleId, username, sourceIp, startTime, endTime, pageable)
                .map(alertMapper::toResponse);
        return ResponseEntity.ok(PagedResponse.from(page));
    }

    @GetMapping("/{id}")
    public ResponseEntity<AlertResponse> getAlert(@PathVariable UUID id) {
        Alert alert = alertService.getAlertById(id);
        return ResponseEntity.ok(alertMapper.toResponse(alert));
    }

    @PatchMapping("/{id}/status")
    public ResponseEntity<AlertResponse> updateStatus(
            @PathVariable UUID id,
            @Valid @RequestBody AlertStatusUpdateRequest request) {
        Alert updated = alertService.updateStatus(id, request.status());
        return ResponseEntity.ok(alertMapper.toResponse(updated));
    }
}
