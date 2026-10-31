package knowledge

import "context"

type ChunkPreview struct {
	ID      string `json:"id"`
	Index   int    `json:"index"`
	Text    string `json:"text"`
	Present bool   `json:"present"`
}
type DocumentInspection struct {
	Chunks  []ChunkPreview `json:"chunks"`
	Stored  int            `json:"stored"`
	Current int            `json:"current"`
	Stale   int            `json:"stale"`
	Matches bool           `json:"matches"`
}

// Inspect reads only this namespace and document, never vectors or connection secrets.
func (s *Service) Inspect(ctx context.Context, d Document) (DocumentInspection, error) {
	out := DocumentInspection{Chunks: []ChunkPreview{}}
	preview := chunks(d, s.owner+"\n"+s.profile)
	for _, c := range preview {
		out.Chunks = append(out.Chunks, ChunkPreview{ID: c.ID, Index: c.Index, Text: c.Text})
	}
	existing, e := s.existingFiltered(ctx, map[string]any{"must": []any{match("owner", s.owner), match("knowledge_id", d.ID)}})
	if e != nil {
		return out, e
	}
	out.Stored = len(existing)
	for i := range out.Chunks {
		out.Chunks[i].Present = existing[out.Chunks[i].ID]
		if out.Chunks[i].Present {
			out.Current++
		}
	}
	out.Stale = out.Stored - out.Current
	out.Matches = out.Current == len(out.Chunks) && out.Stale == 0
	return out, nil
}
