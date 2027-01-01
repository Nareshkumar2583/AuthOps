import axios from 'axios';
import type {
  AlertStatus,
  AnalyticsRange,
  AnalyticsSummary,
  AuthEvent,
  DetectionRulesConfig,
  PagedResponse,
  SecurityAlert,
} from '../types/authops';

const baseURL = import.meta.env.VITE_API_BASE_URL ?? '';

export const apiClient = axios.create({
  baseURL,
  timeout: 10000,
  headers: {
    'Content-Type': 'application/json',
  },
});

export interface EventQueryParams {
  realm?: string;
  status?: string;
  username?: string;
  ipAddress?: string;
  startTime?: string;
  endTime?: string;
  page?: number;
  size?: number;
  sort?: string;
}

export interface AlertQueryParams {
  status?: AlertStatus | '';
  severity?: string;
  realm?: string;
  ruleId?: string;
  username?: string;
  sourceIp?: string;
  startTime?: string;
  endTime?: string;
  page?: number;
  size?: number;
  sort?: string;
}

export const authOpsApi = {
  async getHealth(): Promise<{ status: string }> {
    const { data } = await apiClient.get<{ status: string }>('/actuator/health');
    return data;
  },

  async getAnalyticsSummary(range: AnalyticsRange = '24h'): Promise<AnalyticsSummary> {
    const { data } = await apiClient.get<AnalyticsSummary>('/api/v1/analytics/summary', {
      params: { range },
    });
    return data;
  },

  async getEvents(params: EventQueryParams = {}): Promise<PagedResponse<AuthEvent>> {
    const cleanParams = Object.fromEntries(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== ''),
    );
    const { data } = await apiClient.get<PagedResponse<AuthEvent>>('/api/v1/events', {
      params: cleanParams,
    });
    return data;
  },

  async getAlerts(params: AlertQueryParams = {}): Promise<PagedResponse<SecurityAlert>> {
    const cleanParams = Object.fromEntries(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== ''),
    );
    const { data } = await apiClient.get<PagedResponse<SecurityAlert>>('/api/v1/alerts', {
      params: cleanParams,
    });
    return data;
  },

  async getAlertById(id: string): Promise<SecurityAlert> {
    const { data } = await apiClient.get<SecurityAlert>(`/api/v1/alerts/${id}`);
    return data;
  },

  async updateAlertStatus(id: string, status: AlertStatus): Promise<SecurityAlert> {
    const { data } = await apiClient.patch<SecurityAlert>(`/api/v1/alerts/${id}/status`, { status });
    return data;
  },

  async getDetectionRules(): Promise<DetectionRulesConfig> {
    const { data } = await apiClient.get<DetectionRulesConfig>('/api/v1/detection/rules');
    return data;
  },
};
