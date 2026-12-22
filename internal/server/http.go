package server

import (
	"compress/gzip"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"boitenoire/internal/proto"

	"golang.org/x/crypto/bcrypt"
)

//go:embed web
var webFiles embed.FS

const (
	cookieName = "bn_session"
	sessionTTL = 12 * time.Hour
)

type Server struct {
	Store   *Store
	Version string
	Secure  bool // servi en HTTPS, directement ou derrière un relais

	AI *AI // modèle qui rédige des règles ; nil : pas configuré

	mu       sync.Mutex
	sessions map[string]time.Time
	fails    map[string][]time.Time

	running  sync.Mutex // une seule exécution de règles à la fois
	checking sync.Mutex // de même pour le contrôle d'un brouillon
	draft    draftJob
}

func (s *Server) Handler() http.Handler {
	s.sessions, s.fails = map[string]time.Time{}, map[string][]time.Time{}
	m := http.NewServeMux()
	m.HandleFunc("POST /api/ingest", s.ingest)
	m.HandleFunc("POST /api/login", s.login)
	m.HandleFunc("POST /api/logout", s.logout)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	get := func(p string, f func(r *http.Request, q *query) (any, error)) {
		m.HandleFunc("GET "+p, func(w http.ResponseWriter, r *http.Request) {
			if !s.authed(r) {
				fail(w, http.StatusUnauthorized, "connexion nécessaire")
				return
			}
			q := &query{r: r}
			v, err := f(r, q)
			switch {
			case q.err != nil:
				fail(w, http.StatusBadRequest, q.err.Error())
			case r.Context().Err() != nil:
			case err != nil:
				log.Printf("%s : %v", r.URL.Path, err)
				fail(w, http.StatusInternalServerError, "erreur du serveur, voir son journal")
			case v == nil:
				fail(w, http.StatusNotFound, "introuvable")
			default:
				reply(w, v)
			}
		})
	}
	st := s.Store
	get("/api/hosts", func(r *http.Request, q *query) (any, error) {
		h, err := st.Hosts(r.Context())
		return map[string]any{"now": time.Now().UnixMilli(), "version": s.Version, "hosts": h, "ai": s.AI.name()}, err
	})
	get("/api/graph", func(r *http.Request, q *query) (any, error) {
		from, to := q.window()
		if q.err != nil {
			return nil, nil
		}
		return st.Graph(r.Context(), from, to)
	})
	get("/api/timeline", func(r *http.Request, q *query) (any, error) {
		from, to := q.window()
		h, n := q.int("host", 0), min(max(q.int("n", 120), 10), 500)
		if q.err != nil {
			return nil, nil
		}
		step, b, err := st.Timeline(r.Context(), h, from, to, n)
		return map[string]any{"step": step, "buckets": b}, err
	})
	get("/api/procs", func(r *http.Request, q *query) (any, error) {
		f := q.filter()
		if q.err != nil {
			return nil, nil
		}
		n, l, err := st.Procs(r.Context(), f)
		return map[string]any{"total": n, "max": maxCount, "rows": l}, err
	})
	get("/api/conns", func(r *http.Request, q *query) (any, error) {
		f := q.filter()
		if q.err != nil {
			return nil, nil
		}
		n, l, err := st.Conns(r.Context(), f)
		return map[string]any{"total": n, "max": maxCount, "rows": l}, err
	})
	get("/api/files", func(r *http.Request, q *query) (any, error) {
		f := q.filter()
		if q.err != nil {
			return nil, nil
		}
		n, l, err := st.Files(r.Context(), f)
		return map[string]any{"total": n, "max": maxCount, "rows": l}, err
	})
	get("/api/listeners", func(r *http.Request, q *query) (any, error) {
		from, to := q.window()
		h := q.int("host", 0)
		if q.err != nil {
			return nil, nil
		}
		return st.Listeners(r.Context(), h, from, to)
	})
	get("/api/proc", func(r *http.Request, q *query) (any, error) {
		h, id := q.int("host", 0), q.int("id", 0)
		if q.err != nil {
			return nil, nil
		}
		d, err := st.Proc(r.Context(), h, id)
		if d == nil {
			return nil, err
		}
		return d, err
	})
	s.sigmaRoutes(m, get)
	web, _ := fs.Sub(webFiles, "web")
	files := http.FileServerFS(web)
	m.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		m.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// ---- paramètres ----

type query struct {
	r   *http.Request
	err error
}

func (q *query) int(k string, def int64) int64 {
	v := q.r.URL.Query().Get(k)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		q.err = errors.New("paramètre " + k + " invalide")
	}
	return n
}

func (q *query) window() (from, to int64) {
	now := time.Now().UnixMilli()
	to = q.int("to", now)
	from = q.int("from", to-3600000)
	if q.err == nil && (from >= to || to > now+366*86400000) {
		q.err = errors.New("période invalide")
	}
	return from, to
}

func (q *query) filter() Filter {
	v := q.r.URL.Query()
	f := Filter{Host: q.int("host", 0), Q: v.Get("q"), Kind: v.Get("kind"), Peer: q.int("peer", 0), PeerIP: v.Get("peerIP"),
		Limit: int(min(q.int("limit", 200), 1000)), Offset: int(q.int("offset", 0))}
	f.From, f.To = q.window()
	if len(f.Q) > 200 {
		q.err = errors.New("recherche trop longue")
	}
	return f
}

// ---- réception ----

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UnixMilli()
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	host, err := s.Store.hostByToken(tok)
	if errors.Is(err, errToken) {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if err != nil {
		log.Printf("réception : %v", err)
		http.Error(w, "erreur du serveur", http.StatusInternalServerError)
		return
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, proto.MaxBody)
	if r.Header.Get("Content-Encoding") == "gzip" {
		z, err := gzip.NewReader(body)
		if err != nil {
			http.Error(w, "gzip illisible", http.StatusBadRequest)
			return
		}
		body = z
	}
	lim := &io.LimitedReader{R: body, N: proto.MaxBody}
	var b proto.Batch
	if err := json.NewDecoder(lim).Decode(&b); err != nil {
		var ne net.Error
		switch {
		case lim.N <= 0:
			http.Error(w, "lot trop gros", http.StatusRequestEntityTooLarge)
		case errors.As(err, &ne): // coupure : l'agent doit réessayer
			http.Error(w, "lecture interrompue", http.StatusRequestTimeout)
		default:
			http.Error(w, "lot illisible : "+err.Error(), http.StatusBadRequest)
		}
		return
	}
	if b.Version != proto.Version || b.ID == "" || len(b.ID) > 64 {
		http.Error(w, "version du protocole inconnue", http.StatusBadRequest)
		return
	}
	var skew int64
	if t, err := strconv.ParseInt(r.Header.Get("X-BN-Time"), 10, 64); err == nil {
		skew = t - now
	}
	if err := s.Store.Ingest(host, &b, skew); errors.Is(err, errMachine) {
		http.Error(w, err.Error(), http.StatusForbidden)
	} else if err != nil {
		log.Printf("réception de la machine %d : %v", host, err)
		http.Error(w, "erreur du serveur", http.StatusInternalServerError)
	} else {
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---- session ----

func (s *Server) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.sessions[hash(c.Value)])
}

// throttled limite les essais de mot de passe : cinq échecs par minute et par
// adresse.
func (s *Server) throttled(ip string, failed bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var recent []time.Time
	for _, t := range s.fails[ip] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if failed {
		recent = append(recent, now)
	}
	if len(recent) == 0 {
		delete(s.fails, ip)
	} else {
		s.fails[ip] = recent
	}
	return len(recent) >= 5
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if s.throttled(ip, false) {
		fail(w, http.StatusTooManyRequests, "trop d'essais, réessayez dans une minute")
		return
	}
	var in struct{ Password string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil {
		fail(w, http.StatusBadRequest, "demande illisible")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(s.Store.passwordHash()), []byte(in.Password)) != nil {
		s.throttled(ip, true)
		fail(w, http.StatusForbidden, "mot de passe incorrect")
		return
	}
	tok, now := rand.Text(), time.Now()
	s.mu.Lock()
	for k, t := range s.sessions {
		if now.After(t) {
			delete(s.sessions, k)
		}
	}
	s.sessions[hash(tok)] = now.Add(sessionTTL)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	reply(w, map[string]bool{"ok": true})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.mu.Lock()
		delete(s.sessions, hash(c.Value))
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1})
	reply(w, map[string]bool{"ok": true})
}
