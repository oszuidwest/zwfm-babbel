package models

import "testing"

func TestStoryAfterFind(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		story         Story
		wantTitle     string
		wantText      string
		wantVoiceName string
	}{
		{
			name:      "decodes named HTML entities",
			story:     Story{ID: 1, Title: "Tom &amp; Jerry", Text: "Use &lt;b&gt; tags"},
			wantTitle: "Tom & Jerry",
			wantText:  "Use <b> tags",
		},
		{
			name:      "decodes numeric HTML entities",
			story:     Story{ID: 1, Title: "caf&#233;", Text: "&#169; 2024"},
			wantTitle: "café",
			wantText:  "© 2024",
		},
		{
			name:      "leaves literal ampersands and angle brackets unchanged",
			story:     Story{ID: 1, Title: "Tom & Jerry", Text: "Text with < and > symbols"},
			wantTitle: "Tom & Jerry",
			wantText:  "Text with < and > symbols",
		},
		{
			name:          "populates VoiceName from Voice relation",
			story:         Story{ID: 1, Voice: &Voice{Name: "Test Voice"}},
			wantVoiceName: "Test Voice",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := tt.story
			if err := s.AfterFind(nil); err != nil {
				t.Fatalf("AfterFind error: %v", err)
			}
			if s.Title != tt.wantTitle {
				t.Errorf("Title = %q, want %q", s.Title, tt.wantTitle)
			}
			if s.Text != tt.wantText {
				t.Errorf("Text = %q, want %q", s.Text, tt.wantText)
			}
			if s.VoiceName != tt.wantVoiceName {
				t.Errorf("VoiceName = %q, want %q", s.VoiceName, tt.wantVoiceName)
			}
		})
	}
}
