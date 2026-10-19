import { render, screen, cleanup, act } from '@testing-library/react';
import type { ComponentProps } from 'react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import BackendStatusBanner from './BackendStatusBanner';
import FirewallPanel from './network/FirewallPanel';
import { useSecurityStore } from '../store/useSecurityStore';
import type { BackendReadiness } from '../types';

const readiness = (overrides: Partial<BackendReadiness>): BackendReadiness => ({
  state: 'ready',
  message: 'Privileged service connected.',
  protocolVersion: 1,
  daemonVersion: '0.1.0',
  missingTools: [],
  persistentAccess: true,
  ...overrides,
});

describe('BackendStatusBanner', () => {
  beforeEach(() => {
    useSecurityStore.setState({ backendReadiness: null });
  });

  afterEach(cleanup);

  it('renders nothing while ready', () => {
    useSecurityStore.setState({ backendReadiness: readiness({}) });
    const { container } = render(<BackendStatusBanner />);
    expect(container).toBeEmptyDOMElement();
  });

  it('explains an unavailable service without claiming success', () => {
    useSecurityStore.setState({
      backendReadiness: readiness({
        state: 'service_unavailable',
        message: 'The privileged service is unavailable. Install or start linux-security-hub.service.',
        persistentAccess: false,
      }),
    });
    render(<BackendStatusBanner />);
    expect(screen.getByRole('status')).toHaveTextContent('privileged service is unavailable');
  });

  it('distinguishes an unenrolled account', () => {
    useSecurityStore.setState({
      backendReadiness: readiness({
        state: 'unauthorized',
        message: 'This account is not enrolled for privileged operations.',
      }),
    });
    render(<BackendStatusBanner />);
    expect(screen.getByRole('status')).toHaveTextContent('not enrolled');
  });

  it('clears the banner when the service becomes ready', () => {
    useSecurityStore.setState({
      backendReadiness: readiness({
        state: 'service_unavailable',
        message: 'The privileged service is unavailable.',
      }),
    });
    const { container } = render(<BackendStatusBanner />);
    expect(screen.getByRole('status')).toBeInTheDocument();
    act(() => {
      useSecurityStore.setState({ backendReadiness: readiness({}) });
    });
    expect(container).toBeEmptyDOMElement();
  });
});

describe('FirewallPanel', () => {
  afterEach(cleanup);

  const renderPanel = (props: Partial<ComponentProps<typeof FirewallPanel>> = {}) =>
    render(
      <FirewallPanel
        firewallEnabled={false}
        firewallStatusKnown
        firewallToggling={false}
        onToggle={() => {}}
        {...props}
      />,
    );

  it('shows enabled when the daemon reported a known state', () => {
    renderPanel({ firewallEnabled: true });
    expect(screen.getByText('enabled')).toBeInTheDocument();
  });

  it('never shows an unknown firewall state as disabled', () => {
    renderPanel({ firewallStatusKnown: false });
    expect(screen.getByText('unknown')).toBeInTheDocument();
    expect(screen.queryByText('disabled')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Toggle firewall' })).toBeDisabled();
  });

  it('disables the toggle when the privileged service is unavailable', () => {
    renderPanel({ disabled: true });
    expect(screen.getByRole('button', { name: 'Toggle firewall' })).toBeDisabled();
  });
});
