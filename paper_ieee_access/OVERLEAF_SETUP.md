# Overleaf Setup & *IEEE Access* Submission Guide

Because *IEEE Access* requires its proprietary `ieeeaccess.cls`, `spotcolor.sty`, journal logo assets, and bundled font metrics, the easiest way to compile [main.tex](main.tex) into a camera-ready PDF is inside **Overleaf**.

---

## 1. Open the Official Template on Overleaf
1. Go to Overleaf and open the official **IEEE Access** template (or download the LaTeX ZIP kit from the IEEE Access Author Center under *"Preparing Your Article"* and upload it as a new Overleaf project).
2. Confirm the root directory contains `ieeeaccess.cls`, `spotcolor.sty`, and the logo image files (do **not** put them inside a subfolder).

---

## 2. Import This Manuscript Package
1. Replace the template's `access.tex` (or upload `main.tex` and set it as the **Main document** in Overleaf Menu $\to$ Settings).
2. Create a `figures/` folder in the Overleaf project root and upload all **6 vector PDFs** from `paper_ieee_access/figures/`:
   - `access_protocol_structure.pdf`
   - `access_phase_a_keypool.pdf`
   - `access_client_crypto.pdf`
   - `access_timeline_frodokem.pdf`
   - `access_lan_e2e.pdf`
   - `access_lan_stacked_anatomy.pdf`
3. Select compiler **`pdfLaTeX`** and click **Recompile**.

---

## 3. Fill In Before Submission
- **Pranav's Biography:** Replace the bracketed placeholders `[B.E./B.Tech.]`, `[FIELD]`, `[UNIVERSITY]`, `[CITY, COUNTRY]`, and `[YEAR]` in `main.tex`.
- **Author Headshots (Mandatory for *IEEE Access*):** Replace `\begin{IEEEbiographynophoto}{...}` with:
  ```latex
  \begin{IEEEbiography}[{\includegraphics[width=1in,height=1.25in,clip,keepaspectratio]{author1.eps}}]{Pranav Harithasa}
  ...
  \end{IEEEbiography}
  ```
  - Dimensions: **1 in $\times$ 1.25 in** (25.4 mm $\times$ 31.75 mm)
  - Resolution: **minimum 300 dpi** (EPS, PDF, or TIFF)
- **Check Citation `[15]` (`gomez2026`):** Verify full author list, venue/DOI, or publication details for Gómez-Cambronero et al. (referenced in `c_dispatch/include/key_pool.h`) before final submission.

---

## 4. IEEE Author Portal Upload Checklist
- [ ] **Manuscript PDF** compiled from Overleaf (`< 20` pages recommended; this draft targets ~11–13 pages).
- [ ] **LaTeX Source Bundle** (`.tex`, `.cls`, `.sty`, logos, `figures/*.pdf`) matching the compiled PDF.
- [ ] **Graphical Abstract:** Upload `figures/graphical_abstract.jpg` (already formatted to **`660 × 295 px` JPG, `< 45 KB`**).
- [ ] **Preliminary Conference PDF:** Attach the ICOIN 2027 camera-ready PDF as **supporting/auxiliary material** so editors and reviewers can verify the >60% technical extension.
- [ ] **Check Similarity & Open Access Fee:** Run your lab's iThenticate check if available and confirm *IEEE Access* APC funding with Prof. Kamiyama.
