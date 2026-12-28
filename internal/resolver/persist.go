package resolver

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"time"

	m "github.com/harryheros/dnsnova/internal/dnsmsg"
)

// The answer cache on disk (cache.persist): a header, one record per entry
// and a CRC-32 of everything before it. Each record keeps the upstream's
// response as it was cached (without its OPT record) and when it was
// stored; on load every response is checked again as when it first
// arrived, so a damaged or foreign file cannot put anything in the cache
// that an upstream could not have.
//
//	magic "DNCACHE2" | saved (unix ns, int64) | len(net) u16 | net
//	repeat: 1 | len(key) u16 | key | len(msg) u16 | msg | len(ede) u16 | ede | stored (unix ns)
//	0 | CRC-32 (IEEE) u32
//
// net says whose network the answers were asked for: the ECS option of
// ecs.address, or "clients/24/56" when each client's own was sent (whose
// answers for one network, or for clients without one, are not saved). A
// SHA-256 of who was asked follows: the servers of local.forward, and
// Settings.Source.
//
// The cache lifetime is not saved: it is worked out again from the
// response with the limits in force (cache.min_ttl, max_ttl, ...).
const persistMagic = "DNCACHE2"

// persistMagic1 started the files of 2.4.1 and before, which did not record
// Settings.Source. Those files are discarded cleanly on upgrade rather than
// restored with unknown upstream/validation provenance.
const persistMagic1 = "DNCACHE1"

// ErrCacheFile is returned for a cache file that is damaged or not one.
var ErrCacheFile = errors.New("not a valid cache file")

// SaveCache writes the cache entries that can still be served (fresh, or
// within serve_stale) to w and returns how many. Failures are not kept.
func (r *Resolver) SaveCache(w io.Writer) (int, error) {
	s := r.set.Load()
	now := r.now()
	var list []struct {
		key string
		e   *entry
	}
	for i := range r.cache.shards {
		sh := &r.cache.shards[i]
		sh.mu.RLock()
		for k, e := range sh.m {
			// answers that depend on where they are asked from (private
			// locality) are not kept: short-lived, and one per view; nor
			// those for one client network
			if !e.failure && e.cacheable && e.views == nil && !subnetSlot(k) && e.usableBy(s) && now.Before(e.expire.Add(s.ServeStale)) {
				list = append(list, struct {
					key string
					e   *entry
				}{k, e})
			}
		}
		sh.mu.RUnlock()
	}
	crc := crc32.NewIEEE()
	bw := bufio.NewWriterSize(io.MultiWriter(w, crc), 1<<16)
	var b []byte
	b = append(b, persistMagic...)
	b = binary.BigEndian.AppendUint64(b, uint64(now.UnixNano()))
	b = appendField(b, s.netID(persistMagic))
	bw.Write(b)
	for _, it := range list {
		b = append(b[:0], 1)
		b = appendField(b, []byte(it.key))
		b = appendField(b, it.e.msg)
		b = appendField(b, it.e.ede)
		b = binary.BigEndian.AppendUint64(b, uint64(it.e.stored.UnixNano()))
		if _, err := bw.Write(b); err != nil {
			return 0, err
		}
	}
	bw.WriteByte(0)
	if err := bw.Flush(); err != nil {
		return 0, err
	}
	if _, err := w.Write(binary.BigEndian.AppendUint32(nil, crc.Sum32())); err != nil {
		return 0, err
	}
	return len(list), nil
}

// netID says whose network answers are asked for, and who is asked, in a
// file that starts with magic (see the file format). What changes it also
// empties the cache of a running server (Apply).
func (s *Settings) netID(magic string) []byte {
	id := s.ECS
	if p := s.ClientSubnets; p != nil {
		id = fmt.Appendf(nil, "clients/%d/%d", p.Bits4, p.Bits6)
	}
	who := s.Forward.spec()
	if magic == persistMagic1 {
		if who == "" {
			return id
		}
	} else {
		who += "\x00" + s.Source
	}
	sum := sha256.Sum256([]byte(who))
	return slices.Concat(id, sum[:])
}

func appendField(b, f []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(f)))
	return append(b, f...)
}

// LoadCache reads a file written by SaveCache into the cache and returns
// how many entries it added. Entries past expiration plus serve_stale are left
// out, and so is everything when the file was saved for another client
// subnet (ecs.address), with other forwarded domains or another source:
// those answers were for another network, or from other servers. Nothing is
// added unless the whole file is intact.
//
// The file is read twice, first to see that, then an entry at a time: at
// no time is all of it in memory beside the cache it becomes.
func (r *Resolver) LoadCache(f io.ReadSeeker) (int, error) {
	s := r.set.Load()
	if s.CacheSize <= 0 {
		return 0, nil // nothing would be kept
	}
	if ours, err := readCache(f, s, nil); err != nil || !ours {
		return 0, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	now := r.now()
	pos, neg := r.cache.counts()
	_, err := readCache(f, s, func(key, msg, ede []byte, stored time.Time) {
		e, ok := restore(string(key), bytes.Clone(msg), bytes.Clone(ede), stored, s)
		if !ok || stored.After(now.Add(time.Minute)) || !now.Before(e.expire.Add(s.ServeStale)) {
			return
		}
		if k := string(key); r.cache.get(k) == nil {
			r.cache.set(k, e, s.gen)
		}
	})
	// counted in the cache: it may have room for fewer than the file has
	pos2, neg2 := r.cache.counts()
	return max(pos2+neg2-pos-neg, 0), err
}

// readCache reads a cache file and calls each (if any) for every entry in
// it; what each is given is valid only until it returns. It reports whether
// the answers are for the network, and from the servers, of s.
func readCache(rd io.Reader, s *Settings, each func(key, msg, ede []byte, stored time.Time)) (ours bool, err error) {
	p := &reader{r: bufio.NewReaderSize(rd, 1<<16)}
	magic := string(p.take(0, len(persistMagic)))
	if p.err == nil && magic != persistMagic && magic != persistMagic1 {
		return false, ErrCacheFile
	}
	p.u64() // when it was saved
	netField := p.field(0)
	ours = magic == persistMagic && bytes.Equal(netField, s.netID(magic))
	for {
		tag := p.byte()
		if p.err == nil && tag == 0 {
			break
		}
		key, msg, ede := p.field(0), p.field(1), p.field(2)
		stored := time.Unix(0, int64(p.u64()))
		if p.err != nil {
			return false, p.err
		}
		if tag != 1 {
			return false, ErrCacheFile
		}
		if each != nil {
			each(key, msg, ede, stored)
		}
	}
	sum := p.crc
	if want := p.take(0, 4); p.err != nil {
		return false, p.err
	} else if binary.BigEndian.Uint32(want) != sum {
		return false, fmt.Errorf("%w: checksum mismatch", ErrCacheFile)
	}
	if _, err := p.r.ReadByte(); err != io.EOF {
		return false, ErrCacheFile
	}
	return ours, nil
}

// restore rebuilds an entry from its saved response, checking it as a new
// upstream response for the question its key names.
func restore(key string, msg, ede []byte, stored time.Time, s *Settings) (*entry, bool) {
	if len(msg) < m.HeaderLen || m.U16(msg, 4) != 1 {
		return nil, false
	}
	name, off, err := m.ReadQName(msg, m.HeaderLen)
	if err != nil || off+4 > len(msg) {
		return nil, false
	}
	q := &m.Query{Name: name, Type: m.U16(msg, off), Class: m.U16(msg, off+2)}
	if len(key) == 0 {
		return nil, false
	}
	bits := key[len(key)-1]
	q.DO = bits&1 != 0
	if bits&2 != 0 {
		q.Flags |= m.FlagCD
	}
	if q.CacheKey() != key {
		return nil, false
	}
	e, err := analyze(msg, q)
	if err != nil || !e.cacheable || e.failure {
		return nil, false
	}
	e.limit(s)
	e.ede, e.stored = ede, stored
	e.expire = stored.Add(time.Duration(e.ttl) * time.Second)
	return e, e.cacheable
}

// reader reads the fields of a cache file and sums them up; the first
// error sticks.
type reader struct {
	r   *bufio.Reader
	crc uint32
	buf [4][]byte // reused: what take returns holds until its next use
	err error
}

func (p *reader) take(buf, n int) []byte {
	if p.err != nil {
		return nil
	}
	if cap(p.buf[buf]) < n {
		p.buf[buf] = make([]byte, max(n, 512))
	}
	out := p.buf[buf][:n]
	if _, err := io.ReadFull(p.r, out); err != nil {
		if p.err = err; err == io.EOF || err == io.ErrUnexpectedEOF {
			p.err = ErrCacheFile // cut short
		}
		return nil
	}
	p.crc = crc32.Update(p.crc, crc32.IEEETable, out)
	return out
}

func (p *reader) byte() byte {
	if b := p.take(3, 1); b != nil {
		return b[0]
	}
	return 0
}

func (p *reader) u64() uint64 {
	if b := p.take(3, 8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (p *reader) field(buf int) []byte {
	if b := p.take(3, 2); b != nil {
		return p.take(buf, int(binary.BigEndian.Uint16(b)))
	}
	return nil
}
