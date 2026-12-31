package systemd

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/alpkeskin/gotoon"
	"github.com/coreos/go-systemd/v22/dbus"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	auth_pkg "github.com/openSUSE/systemd-mcp/authkeeper"
	"github.com/openSUSE/systemd-mcp/internal/pkg/util"
	"github.com/stretchr/testify/assert"
)

type mockDbusConnection struct {
	DbusConnection
	listUnits           func() ([]dbus.UnitStatus, error)
	listUnitsFiltered   func(states []string) ([]dbus.UnitStatus, error)
	listUnitsByPatterns func(patterns []string, states []string) ([]dbus.UnitStatus, error)
	listUnitFiles       func() ([]dbus.UnitFile, error)
	getAllProperties    func(unitName string) (map[string]interface{}, error)
	startUnit           func(name string, mode string, ch chan<- string) (int, error)
	stopUnit            func(name string, mode string, ch chan<- string) (int, error)
	restartUnit         func(name string, mode string, ch chan<- string) (int, error)
	reloadOrRestartUnit func(name string, mode string, ch chan<- string) (int, error)
	killUnit            func(name string, signal int32)
	enableUnitFiles     func(files []string, runtime bool, force bool) (bool, []dbus.EnableUnitFileChange, error)
	disableUnitFiles    func(files []string, runtime bool) ([]dbus.DisableUnitFileChange, error)
}

func (m *mockDbusConnection) ListUnitsContext(ctx context.Context) ([]dbus.UnitStatus, error) {
	return m.listUnits()
}

func (m *mockDbusConnection) ListUnitsFilteredContext(ctx context.Context, states []string) ([]dbus.UnitStatus, error) {
	return m.listUnitsFiltered(states)
}

func (m *mockDbusConnection) ListUnitsByPatternsContext(ctx context.Context, states []string, patterns []string) ([]dbus.UnitStatus, error) {
	return m.listUnitsByPatterns(patterns, states)
}

func (m *mockDbusConnection) ListUnitFilesContext(ctx context.Context) ([]dbus.UnitFile, error) {
	if m.listUnitFiles != nil {
		return m.listUnitFiles()
	}
	return nil, nil
}

func (m *mockDbusConnection) GetAllPropertiesContext(ctx context.Context, unitName string) (map[string]interface{}, error) {
	return m.getAllProperties(unitName)
}

func (m *mockDbusConnection) StartUnitContext(ctx context.Context, name string, mode string, ch chan<- string) (int, error) {
	if m.startUnit != nil {
		return m.startUnit(name, mode, ch)
	}
	return 0, nil
}

func (m *mockDbusConnection) StopUnitContext(ctx context.Context, name string, mode string, ch chan<- string) (int, error) {
	if m.stopUnit != nil {
		return m.stopUnit(name, mode, ch)
	}
	return 0, nil
}

func (m *mockDbusConnection) RestartUnitContext(ctx context.Context, name string, mode string, ch chan<- string) (int, error) {
	if m.restartUnit != nil {
		return m.restartUnit(name, mode, ch)
	}
	return 0, nil
}

func (m *mockDbusConnection) ReloadOrRestartUnitContext(ctx context.Context, name string, mode string, ch chan<- string) (int, error) {
	if m.reloadOrRestartUnit != nil {
		return m.reloadOrRestartUnit(name, mode, ch)
	}
	return 0, nil
}

func (m *mockDbusConnection) KillUnitContext(ctx context.Context, name string, signal int32) {
	if m.killUnit != nil {
		m.killUnit(name, signal)
	}
}

func (m *mockDbusConnection) EnableUnitFilesContext(ctx context.Context, files []string, runtime bool, force bool) (bool, []dbus.EnableUnitFileChange, error) {
	if m.enableUnitFiles != nil {
		return m.enableUnitFiles(files, runtime, force)
	}
	return false, nil, nil
}

func (m *mockDbusConnection) DisableUnitFilesContext(ctx context.Context, files []string, runtime bool) ([]dbus.DisableUnitFileChange, error) {
	if m.disableUnitFiles != nil {
		return m.disableUnitFiles(files, runtime)
	}
	return nil, nil
}

func TestListLoadedUnits(t *testing.T) {
	tests := []struct {
		name          string
		params        *ListLoadedUnitsParams
		mockListUnits func(patterns []string, states []string) ([]dbus.UnitStatus, error)
		mockGetProps  func(unitName string) (map[string]interface{}, error)
		useToon       bool
		want          []mcp.Content
		wantErr       bool
	}{
		{
			name: "success by name with properties",
			params: &ListLoadedUnitsParams{
				Patterns:   []string{"test.service"},
				Properties: true,
			},
			mockListUnits: func(patterns []string, states []string) ([]dbus.UnitStatus, error) {
				return []dbus.UnitStatus{{Name: "test.service"}}, nil
			},
			mockGetProps: func(unitName string) (map[string]interface{}, error) {
				return map[string]interface{}{"Id": unitName}, nil
			},
			want: []mcp.Content{
				&mcp.TextContent{
					Text: fmt.Sprintf(`{"host":%q,"Id":"test.service","Description":"","LoadState":"","FragmentPath":"","UnitFileState":"","UnitFilePreset":"","ActiveState":"","SubState":"","ActiveEnterTimestamp":0,"InvocationID":"","MainPID":0,"ExecMainPID":0,"ExecMainStatus":0,"TasksCurrent":0,"TasksMax":0,"CPUUsageNSec":0,"ControlGroup":"","ExecStartPre":null,"ExecStart":null,"Restart":"","MemoryCurrent":0}`, util.LocalHostName()),
				},
			},
			wantErr: false,
		},
		{
			name: "success by state without properties",
			params: &ListLoadedUnitsParams{
				State: "running",
			},
			mockListUnits: func(patterns []string, states []string) ([]dbus.UnitStatus, error) {
				return []dbus.UnitStatus{{Name: "test.service", ActiveState: "running", Description: "Test Service"}}, nil
			},
			want: []mcp.Content{
				&mcp.TextContent{
					Text: fmt.Sprintf(`{"host":%q,"state":"running","units":["test.service"]}`, util.LocalHostName()),
				},
			},
			wantErr: false,
		},
		{
			name: "success with description",
			params: &ListLoadedUnitsParams{
				State:              "running",
				IncludeDescription: true,
			},
			mockListUnits: func(patterns []string, states []string) ([]dbus.UnitStatus, error) {
				return []dbus.UnitStatus{{Name: "test.service", ActiveState: "running", Description: "Test Service"}}, nil
			},
			want: []mcp.Content{
				&mcp.TextContent{
					Text: fmt.Sprintf(`{"host":%q,"state":"running","units":[{"name":"test.service","description":"Test Service"}]}`, util.LocalHostName()),
				},
			},
			wantErr: false,
		},
		{
			name: "no units found",
			params: &ListLoadedUnitsParams{
				Patterns: []string{"nonexistent.service"},
			},
			mockListUnits: func(patterns []string, states []string) ([]dbus.UnitStatus, error) {
				return []dbus.UnitStatus{}, nil
			},
			want: []mcp.Content{
				&mcp.TextContent{Text: fmt.Sprintf(`{"host":%q}`, util.LocalHostName())},
			},
			wantErr: false,
		},
		{
			name: "dbus error on list units",
			params: &ListLoadedUnitsParams{
				Patterns: []string{"test.service"},
			},
			mockListUnits: func(patterns []string, states []string) ([]dbus.UnitStatus, error) {
				return nil, fmt.Errorf("dbus error")
			},
			wantErr: true,
		},
		{
			name: "success with toon encoding enabled",
			params: &ListLoadedUnitsParams{
				State: "running",
			},
			mockListUnits: func(patterns []string, states []string) ([]dbus.UnitStatus, error) {
				return []dbus.UnitStatus{{Name: "test.service", ActiveState: "running", Description: "Test Service"}}, nil
			},
			useToon: true,
			want: []mcp.Content{
				&mcp.TextContent{
					Text: func() string {
						res := map[string]any{
							"host":  util.LocalHostName(),
							"state": "running",
							"units": []any{"test.service"},
						}
						out, _ := gotoon.Encode(&res)
						return out
					}(),
				},
			},
			wantErr: false,
		},
		{
			name: "success with properties and toon encoding enabled",
			params: &ListLoadedUnitsParams{
				Patterns:   []string{"test.service"},
				Properties: true,
				Verbose:    true,
			},
			mockListUnits: func(patterns []string, states []string) ([]dbus.UnitStatus, error) {
				return []dbus.UnitStatus{{Name: "test.service"}}, nil
			},
			mockGetProps: func(unitName string) (map[string]interface{}, error) {
				return map[string]interface{}{"Id": unitName}, nil
			},
			useToon: true,
			want: []mcp.Content{
				&mcp.TextContent{
					Text: func() string {
						props := map[string]interface{}{"Id": "test.service", "host": util.LocalHostName()}
						out, _ := gotoon.Encode(&props)
						return out
					}(),
				},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, _ := auth_pkg.NewNoAuth(true, true)
			conn := &Connection{
				dbus: &mockDbusConnection{
					listUnitsByPatterns: tt.mockListUnits,
					getAllProperties:    tt.mockGetProps,
				},
				auth: auth,
			}
			if tt.useToon {
				conn.Encoder.UseToon()
			}

			got, nil, err := conn.ListLoadedUnits(context.Background(), nil, tt.params)
			if (err != nil) != tt.wantErr {
				t.Errorf("ListLoadedUnits() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr {
				if len(got.Content) != len(tt.want) {
					t.Errorf("ListLoadedUnits() got = %v, want %v", got.Content, tt.want)
					return
				}
				for i := range got.Content {
					gotText := got.Content[i].(*mcp.TextContent).Text
					wantText := tt.want[i].(*mcp.TextContent).Text

					if tt.useToon {
						assert.Equal(t, wantText, gotText)
					} else {
						assert.JSONEq(t, wantText, gotText)
					}
				}
			}
		})
	}
}

func TestListUnitFiles(t *testing.T) {
	tests := []struct {
		name          string
		params        *ListUnitFilesParams
		mockListFiles func() ([]dbus.UnitFile, error)
		mockGetProps  func(unitName string) (map[string]interface{}, error)
		want          []mcp.Content
		wantErr       bool
	}{
		{
			name:   "success list files",
			params: &ListUnitFilesParams{},
			mockListFiles: func() ([]dbus.UnitFile, error) {
				return []dbus.UnitFile{{Path: "/etc/systemd/system/test.service", Type: "enabled"}}, nil
			},
			want: []mcp.Content{
				&mcp.TextContent{
					Text: fmt.Sprintf(`{"host":%q,"state":"enabled","units":["test.service"]}`, util.LocalHostName()),
				},
			},
			wantErr: false,
		},
		{
			name: "list files filtered by pattern",
			params: &ListUnitFilesParams{
				Patterns: []string{"*.service"},
			},
			mockListFiles: func() ([]dbus.UnitFile, error) {
				return []dbus.UnitFile{
					{Path: "/etc/systemd/system/test.service", Type: "enabled"},
					{Path: "/etc/systemd/system/test.socket", Type: "disabled"},
				}, nil
			},
			want: []mcp.Content{
				&mcp.TextContent{
					Text: fmt.Sprintf(`{"host":%q,"state":"enabled","units":["test.service"]}`, util.LocalHostName()),
				},
			},
			wantErr: false,
		},
		{
			name: "success with description",
			params: &ListUnitFilesParams{
				IncludeDescription: true,
			},
			mockListFiles: func() ([]dbus.UnitFile, error) {
				return []dbus.UnitFile{{Path: "/etc/systemd/system/test.service", Type: "enabled"}}, nil
			},
			mockGetProps: func(unitName string) (map[string]interface{}, error) {
				return map[string]interface{}{"Description": "Test Service"}, nil
			},
			want: []mcp.Content{
				&mcp.TextContent{
					Text: fmt.Sprintf(`{"host":%q,"state":"enabled","units":[{"name":"test.service","description":"Test Service"}]}`, util.LocalHostName()),
				},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, _ := auth_pkg.NewNoAuth(true, true)
			conn := &Connection{
				dbus: &mockDbusConnection{
					listUnitFiles:    tt.mockListFiles,
					getAllProperties: tt.mockGetProps,
				},
				auth: auth,
			}

			got, nil, err := conn.ListUnitFiles(context.Background(), nil, tt.params)
			if (err != nil) != tt.wantErr {
				t.Errorf("ListUnitFiles() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr {
				if len(got.Content) != len(tt.want) {
					t.Errorf("ListUnitFiles() got = %v, want %v", got.Content, tt.want)
					return
				}
				for i := range got.Content {
					gotText := got.Content[i].(*mcp.TextContent).Text
					wantText := tt.want[i].(*mcp.TextContent).Text

					assert.JSONEq(t, wantText, gotText)
				}
			}
		})
	}
}

func TestChangeUnitState(t *testing.T) {
	tests := []struct {
		name     string
		params   *ChangeUnitStateParams
		mockDbus *mockDbusConnection
		wantErr  bool
	}{
		{
			name: "start unit success",
			params: &ChangeUnitStateParams{
				Name:   "test.service",
				Action: "start",
			},
			mockDbus: &mockDbusConnection{
				startUnit: func(name string, mode string, ch chan<- string) (int, error) {
					if name != "test.service" {
						return 0, fmt.Errorf("wrong name")
					}
					if mode != "replace" {
						return 0, fmt.Errorf("wrong mode")
					}
					ch <- "done"
					return 0, nil
				},
			},
			wantErr: false,
		},
		{
			name: "restart unit success",
			params: &ChangeUnitStateParams{
				Name:   "test.service",
				Action: "restart_force",
			},
			mockDbus: &mockDbusConnection{
				restartUnit: func(name string, mode string, ch chan<- string) (int, error) {
					if name != "test.service" {
						return 0, fmt.Errorf("wrong name")
					}
					ch <- "done"
					return 0, nil
				},
			},
			wantErr: false,
		},

		{
			name: "reload success",
			params: &ChangeUnitStateParams{
				Name:   "test.service",
				Action: "reload",
			},
			mockDbus: &mockDbusConnection{
				reloadOrRestartUnit: func(name string, mode string, ch chan<- string) (int, error) {
					ch <- "done"
					return 0, nil
				},
			},
			wantErr: false,
		},
		{
			name: "enable success",
			params: &ChangeUnitStateParams{
				Name:   "test.service",
				Action: "enable",
			},
			mockDbus: &mockDbusConnection{
				enableUnitFiles: func(files []string, runtime bool, force bool) (bool, []dbus.EnableUnitFileChange, error) {
					return true, []dbus.EnableUnitFileChange{{Type: "symlink", Filename: "foo", Destination: "bar"}}, nil
				},
			},
			wantErr: false,
		},
		{
			name: "invalid action",
			params: &ChangeUnitStateParams{
				Name:   "test.service",
				Action: "dance",
			},
			mockDbus: &mockDbusConnection{},
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, _ := auth_pkg.NewNoAuth(true, true)
			conn := &Connection{
				dbus:     tt.mockDbus,
				auth:     auth,
				rchannel: make(chan string, 10),
			}

			_, _, err := conn.ChangeUnitState(context.Background(), nil, tt.params)
			if (err != nil) != tt.wantErr {
				t.Errorf("ChangeUnitState() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestChangeUnitStateWaitsForJobResult(t *testing.T) {
	auth, _ := auth_pkg.NewNoAuth(true, true)
	conn := &Connection{
		dbus: &mockDbusConnection{
			startUnit: func(name string, mode string, ch chan<- string) (int, error) {
				go func() {
					time.Sleep(50 * time.Millisecond)
					ch <- "failed"
				}()
				return 1, nil
			},
		},
		auth:     auth,
		rchannel: make(chan string, 1),
	}
	res, _, err := conn.ChangeUnitState(context.Background(), nil, &ChangeUnitStateParams{
		Name:    "regression.service",
		Action:  "start",
		TimeOut: 1,
	})
	if err != nil {
		t.Fatalf("ChangeUnitState() error = %v", err)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	assert.Contains(t, text, "failed")
	assert.NotContains(t, text, "Finished")
}

func TestChangeUnitStateTimeoutReportsUnknown(t *testing.T) {
	auth, _ := auth_pkg.NewNoAuth(true, true)
	conn := &Connection{
		dbus: &mockDbusConnection{
			startUnit: func(name string, mode string, ch chan<- string) (int, error) {
				return 1, nil
			},
		},
		auth:     auth,
		rchannel: make(chan string, 1),
	}
	res, _, err := conn.ChangeUnitState(context.Background(), nil, &ChangeUnitStateParams{
		Name:    "regression.service",
		Action:  "start",
		TimeOut: 1,
	})
	if err != nil {
		t.Fatalf("ChangeUnitState() error = %v", err)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	assert.Contains(t, text, "UNKNOWN")
	assert.NotContains(t, text, "Finished")
}

func TestCheckForRestartReloadRunningNoResultIsUnknown(t *testing.T) {
	auth, _ := auth_pkg.NewNoAuth(true, true)
	conn := &Connection{
		auth:     auth,
		rchannel: make(chan string, 1),
	}
	res, _, err := conn.CheckForRestartReloadRunning(context.Background(), nil, &RestartReloadParams{})
	if err != nil {
		t.Fatalf("CheckForRestartReloadRunning() error = %v", err)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	assert.Contains(t, text, "UNKNOWN")
	assert.NotContains(t, text, "Finished")
}
