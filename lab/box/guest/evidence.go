package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const frameBegin = "BLUEFIRE-BOX-EVIDENCE-V1"
const frameEnd = "BLUEFIRE-BOX-EVIDENCE-END"

func frameEvidence(evidence Evidence) ([]byte, error) {
	if !evidenceNonce.MatchString(evidence.Nonce) {
		return nil, errors.New("evidence nonce is invalid")
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		return nil, fmt.Errorf("encode evidence: %w", err)
	}
	if len(raw) == 0 || len(raw) > maxSerialJSONBytes {
		return nil, fmt.Errorf("evidence must contain 1 to %d bytes", maxSerialJSONBytes)
	}
	digest := sha256.Sum256(raw)
	encoded := base64.StdEncoding.EncodeToString(raw)
	frame := fmt.Sprintf(
		"%s %s %d %s\n%s\n%s\n",
		frameBegin,
		evidence.Nonce,
		len(raw),
		hex.EncodeToString(digest[:]),
		encoded,
		frameEnd,
	)
	return []byte(frame), nil
}

func writeEvidence(path string, evidence Evidence) error {
	frame, err := frameEvidence(evidence)
	if err != nil {
		return err
	}
	if path == "-" {
		written, err := os.Stdout.Write(frame)
		if err == nil && written != len(frame) {
			err = io.ErrShortWrite
		}
		return err
	}
	handle, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return fmt.Errorf("open serial evidence path: %w", err)
	}
	defer handle.Close()
	if written, err := handle.Write(frame); err != nil {
		return fmt.Errorf("write serial evidence: %w", err)
	} else if written != len(frame) {
		return fmt.Errorf("write serial evidence: %w", io.ErrShortWrite)
	}
	info, err := handle.Stat()
	if err != nil {
		return fmt.Errorf("inspect serial evidence path: %w", err)
	}
	if info.Mode().IsRegular() {
		if err := handle.Sync(); err != nil {
			return fmt.Errorf("sync serial evidence: %w", err)
		}
	} else if info.Mode()&os.ModeCharDevice == 0 {
		return errors.New("serial evidence path is neither a regular file nor a character device")
	}
	return nil
}

func parseFrame(frame []byte) ([]byte, error) {
	lines := splitLines(frame)
	if len(lines) != 3 || lines[2] != frameEnd {
		return nil, errors.New("evidence frame has the wrong number of lines")
	}
	fields := strings.Fields(lines[0])
	if len(fields) != 4 || fields[0] != frameBegin || !evidenceNonce.MatchString(fields[1]) {
		return nil, errors.New("evidence frame header is invalid")
	}
	length, err := strconv.Atoi(fields[2])
	if err != nil || strconv.Itoa(length) != fields[2] {
		return nil, errors.New("evidence frame length is invalid")
	}
	digestText := fields[3]
	if length < 1 || length > maxSerialJSONBytes || len(digestText) != sha256.Size*2 {
		return nil, errors.New("evidence frame header is out of bounds")
	}
	raw, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, stringReader(lines[1])))
	if err != nil || len(raw) != length {
		return nil, errors.New("evidence frame payload is invalid")
	}
	if base64.StdEncoding.EncodeToString(raw) != lines[1] {
		return nil, errors.New("evidence frame payload is not canonical base64")
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != digestText {
		return nil, errors.New("evidence frame digest mismatch")
	}
	expectedHeader := fmt.Sprintf("%s %s %d %s", frameBegin, fields[1], length, digestText)
	if lines[0] != expectedHeader {
		return nil, errors.New("evidence frame header is not canonical")
	}
	var evidence Evidence
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&evidence); err != nil || requireJSONEOF(decoder) != nil || evidence.Nonce != fields[1] {
		return nil, errors.New("evidence frame nonce does not match its JSON payload")
	}
	return raw, nil
}

type textReader struct {
	text   string
	offset int
}

func stringReader(value string) *textReader {
	return &textReader{text: value}
}

func (reader *textReader) Read(destination []byte) (int, error) {
	if reader.offset >= len(reader.text) {
		return 0, io.EOF
	}
	count := copy(destination, reader.text[reader.offset:])
	reader.offset += count
	return count, nil
}

func splitLines(value []byte) []string {
	lines := []string{}
	start := 0
	for index, character := range value {
		if character == '\n' {
			lines = append(lines, string(value[start:index]))
			start = index + 1
		}
	}
	if start < len(value) {
		lines = append(lines, string(value[start:]))
	}
	return lines
}
