package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

type State struct {
	KeyID     string    `json:"key_id"`
	CreatedAt time.Time `json:"created_at"`
}

type StateManager struct {
	path string
}

func NewStateManager(path string) *StateManager {
	return &StateManager{path: path}
}

func (m *StateManager) Load() (State, error) {
	data, err := os.ReadFile(m.path)
	if os.IsNotExist(err) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}

	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return State{}, err
	}
	return s, nil
}

func (m *StateManager) Save(keyID string) error {
	if err := os.MkdirAll(filepath.Dir(m.path), 0700); err != nil {
		return err
	}

	s := State{
		KeyID:     keyID,
		CreatedAt: time.Now().UTC(),
	}

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}

	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}
