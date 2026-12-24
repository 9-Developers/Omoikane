package forgejo

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"9dev.tech/omoikane/internal/config"
)

const (
	maxArchiveBytes   = 32 << 20
	maxExtractedBytes = 64 << 20
)

// ErrTooLarge is returned when a response, archive, or the reports inside an
// archive exceed their size limit.
var ErrTooLarge = errors.New("size limit exceeded")

// Report is a SARIF file extracted from an artifact.
type Report struct {
	// Name is the file's path inside the archive. It is untrusted.
	Name string
	Data []byte
}

// DownloadReports downloads an artifact and returns the SARIF files in it.
// The result is empty if the artifact has none.
func (c *Client) DownloadReports(ctx context.Context, repo config.RepoName, artifactID int64) ([]Report, error) {
	reports, err := c.downloadReports(ctx, repo, artifactID)
	if err != nil {
		return nil, fmt.Errorf("forgejo: download %s artifact %d: %w", repo, artifactID, err)
	}
	return reports, nil
}

func (c *Client) downloadReports(ctx context.Context, repo config.RepoName, artifactID int64) ([]Report, error) {
	resp, err := c.get(ctx, repo, fmt.Sprintf("artifacts/%d/zip", artifactID), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > c.maxArchiveBytes {
		return nil, ErrTooLarge
	}
	data, err := readLimited(resp.Body, c.maxArchiveBytes)
	if err != nil {
		return nil, err
	}
	return extractReports(data, c.maxExtractedBytes)
}

// extractReports returns the SARIF files in a zip archive. The limit applies
// to their combined size, measured while decompressing because the sizes in
// the archive's headers are untrusted.
func extractReports(archive []byte, limit int64) ([]Report, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	var reports []Report
	for _, f := range zr.File {
		if !f.Mode().IsRegular() || !strings.EqualFold(path.Ext(f.Name), ".sarif") {
			continue
		}
		data, err := extractFile(f, limit)
		if err != nil {
			return nil, fmt.Errorf("extract %q: %w", f.Name, err)
		}
		limit -= int64(len(data))
		reports = append(reports, Report{Name: f.Name, Data: data})
	}
	return reports, nil
}

func extractFile(f *zip.File, limit int64) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return readLimited(r, limit)
}
