import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { authOpsApi } from '../services/api';

vi.mock('../services/api', () => ({
  authOpsApi: {
    getHealth: vi.fn(),
    getAnalyticsSummary: vi.fn(),
    getEvents: vi.fn(),
    getAlerts: vi.fn(),
    getAlertById: vi.fn(),
    updateAlertStatus: vi.fn(),
    getDetectionRules: vi.fn(),
  },
}));

const mockedApi = vi.mocked(authOpsApi);

describe('AuthOps SOC Dashboard', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders Overview KPIs from backend analytics API', async () => {
    mockedApi.getAnalyticsSummary.mockResolvedValue({
      range: '24h',
      startTime: '2027-01-01T00:00:00Z',
      endTime: '2027-01-02T00:00:00Z',
      overview: {
        totalAttempts: 42,
        successfulLogins: 30,
        failedLogins: 12,
        failurePercentage: 28.6,
        activeAlerts: 3,
        criticalAlerts: 1,
        uniqueUsers: 9,
        uniqueSourceIps: 4,
      },
      activityTrend: [{ bucket: '10:00', successCount: 5, failureCount: 2, totalCount: 7 }],
      realmBreakdown: [{ name: 'authops', count: 42 }],
      failureReasons: [{ name: 'invalid_user_credentials', count: 12 }],
      topSourceIps: [{ name: '127.0.0.1', count: 20 }],
      topTargetedAccounts: [{ name: 'alice', count: 10 }],
    });
    mockedApi.getAlerts.mockResolvedValue({
      content: [],
      page: 0,
      size: 5,
      totalElements: 0,
      totalPages: 0,
    });

    render(
      <MemoryRouter initialEntries={['/']}>
        <AppRoutes />
      </MemoryRouter>,
    );

    expect(await screen.findByText('42')).toBeInTheDocument();
    expect(screen.getByText('28.6%')).toBeInTheDocument();
    expect(screen.getByText('Security Overview')).toBeInTheDocument();
  });

  it('filters alerts, paginates, and acknowledges an alert', async () => {
    const user = userEvent.setup();
    mockedApi.getAlerts.mockResolvedValue({
      content: [
        {
          id: '11111111-1111-1111-1111-111111111111',
          ruleId: 'BRUTE_FORCE_001',
          ruleName: 'Account Brute-Force Detection',
          severity: 'HIGH',
          title: 'Repeated failed login attempts',
          description: 'Repeated failures',
          realm: 'authops',
          username: 'alice',
          sourceIp: '10.0.0.5',
          riskScore: 65,
          status: 'OPEN',
          occurrenceCount: 10,
          firstSeenAt: '2027-01-01T10:00:00Z',
          lastSeenAt: '2027-01-01T10:02:00Z',
          acknowledgedAt: null,
          resolvedAt: null,
          evidence: {},
        },
      ],
      page: 0,
      size: 10,
      totalElements: 1,
      totalPages: 1,
    });
    mockedApi.updateAlertStatus.mockResolvedValue({
      id: '11111111-1111-1111-1111-111111111111',
      ruleId: 'BRUTE_FORCE_001',
      ruleName: 'Account Brute-Force Detection',
      severity: 'HIGH',
      title: 'Repeated failed login attempts',
      description: 'Repeated failures',
      realm: 'authops',
      username: 'alice',
      sourceIp: '10.0.0.5',
      riskScore: 65,
      status: 'ACKNOWLEDGED',
      occurrenceCount: 10,
      firstSeenAt: '2027-01-01T10:00:00Z',
      lastSeenAt: '2027-01-01T10:02:00Z',
      acknowledgedAt: '2027-01-01T10:03:00Z',
      resolvedAt: null,
      evidence: {},
    });

    render(
      <MemoryRouter initialEntries={['/alerts']}>
        <AppRoutes />
      </MemoryRouter>,
    );

    expect(await screen.findByText('Account Brute-Force Detection')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('Filter by status'), 'OPEN');
    await waitFor(() =>
      expect(mockedApi.getAlerts).toHaveBeenLastCalledWith(
        expect.objectContaining({ status: 'OPEN', page: 0, size: 10 }),
      ),
    );

    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    await waitFor(() =>
      expect(mockedApi.updateAlertStatus).toHaveBeenCalledWith(
        '11111111-1111-1111-1111-111111111111',
        'ACKNOWLEDGED',
      ),
    );
  });

  it('displays error state and toggles responsive navigation', async () => {
    const user = userEvent.setup();
    mockedApi.getAnalyticsSummary.mockRejectedValue(new Error('Network Error'));
    mockedApi.getAlerts.mockRejectedValue(new Error('Network Error'));

    render(
      <MemoryRouter initialEntries={['/']}>
        <AppRoutes />
      </MemoryRouter>,
    );

    expect(await screen.findByText('Failed to load overview metrics from AuthOps backend.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();

    const toggle = screen.getByRole('button', { name: 'Toggle navigation' });
    await user.click(toggle);
    expect(screen.getByRole('navigation', { name: 'Main navigation' })).toBeInTheDocument();
  });
});
