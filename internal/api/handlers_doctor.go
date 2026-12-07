package api

import (
	"net/http"

	"github.com/fnosvpn/fnosvpn/internal/doctor"
)

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	rep := doctor.Run(r.Context(), s.d.Exec, doctor.DefaultEnv())
	WriteJSON(w, http.StatusOK, rep)
}
