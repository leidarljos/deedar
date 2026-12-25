.. raw:: html

   <div class="vi-hero">
     <div class="vi-hero-brand">
       <img class="vi-hero-mark" src="_static/mark.svg" width="64" height="64" alt="" />
       <div>
         <p class="vi-hero-name">deedar</p>
         <p class="vi-hero-tag">What did this unit of work produce?</p>
       </div>
     </div>
     <p class="vi-hero-tagline">deedar records each product of the work: the hash of the file, who made it and what it was made from.</p>
     <div class="vi-hero-actions">
       <a class="vi-btn vi-btn-gold" href="getting-started.html">Get started</a>
       <a class="vi-btn vi-btn-ghost" href="install.html">Installation</a>
     </div>
   </div>

Install
=======

.. code:: console

   $ cargo install --locked deedar-cli

First minute
============

.. code:: console

   $ export DEEDAR_URL=file:///tmp/deeds
   $ export DEEDAR_HOST_SIGNING_KEY=off
   $ echo 'fn main() {}' > note.rs
   $ deedar create file --name "the parser patch" --path note.rs --agent you
   id=deed-file-the-parser-patch kind=file name=the parser patch
   paths=sha256:536e506bb90914c243a12b397b9a998f85ae2cbd9ba02dfd03a9e155ca5ca0f4
   sources=
   producedBy=you -
   grants=
   face=document
   file=sha256:536e506bb90914c243a12b397b9a998f85ae2cbd9ba02dfd03a9e155ca5ca0f4
   accession=deed-file-the-parser-patch
   $ deedar evidence deed-file-the-parser-patch
   id=deed-file-the-parser-patch ok
   producedBy=you -
   time=1700000000
   $ deedar log head
   size=1 root=b1799b9f22404b3626b3c43e80f26232922113b997a1e3377bc803ff799f4ee8

``create`` stores the file and prints its deed. The last line of that answer is
the accession, the name that a ticket or a note cites. ``evidence`` says that the
bytes are unchanged. ``log head`` prints how many deeds the log holds and the
hash over all of them.

These commands ran in a new store, with signing off and the clock stopped. When
you run them, the time and the root differ and the other lines do not. The
:doc:`tutorial <getting-started>` goes on from here: it replaces the deed with a newer one, hands it
over, and checks it.

What it does
============

deedar keeps the product of one unit of work: the bytes under their hash, who
produced them, and the deeds they were made from. The next unit of work opens
that product by its accession. A better version is a new deed with
``--supersedes``, so the earlier accession still resolves and ``current`` prints
the newest one.

Each deed goes into a log, so a later reader can see whether one was removed.
An inclusion proof shows that one deed is in the log, and a consistency proof
shows that a later log extends an earlier one. The :doc:`concepts <concepts>` page draws the parts. The :doc:`explanation <explanation>`
says what a signature covers and what the log adds. The :doc:`changelog <changelog>` records each
version.

This site documents deedar 0.9.0.

Guides
======

.. raw:: html

   <div class="vi-grid">
     <a class="vi-card" href="install.html"><strong>Installation</strong><span>Linux, macOS, and Windows, from a release archive, cargo binstall, crates.io, or a checkout.</span></a>
     <a class="vi-card" href="getting-started.html"><strong>Tutorial</strong><span>Mint a deed, supersede it, and check the bag on a second store.</span></a>
     <a class="vi-card" href="howto.html"><strong>How-to guides</strong><span>Sign a handover, import it, audit a log, backfill, and serve the store.</span></a>
     <a class="vi-card" href="concepts.html"><strong>Topics</strong><span>The concepts diagram, what the log adds, and the seat this crate sits in.</span></a>
     <a class="vi-card" href="reference.html"><strong>Reference</strong><span>Verbs, kinds, accessions, the store layout, the log, and the environment.</span></a>
     <a class="vi-card" href="api.html"><strong>API reference</strong><span>Public items of the deed and deedar crates, generated from rustdoc.</span></a>
   </div>

.. toctree::
   :maxdepth: 1
   :caption: Install
   :hidden:

   install

.. toctree::
   :maxdepth: 1
   :caption: Tutorials
   :hidden:

   getting-started

.. toctree::
   :maxdepth: 1
   :caption: How-to guides
   :hidden:

   howto

.. toctree::
   :maxdepth: 1
   :caption: Topics
   :hidden:

   concepts
   explanation
   seat

.. toctree::
   :maxdepth: 1
   :caption: Reference
   :hidden:

   reference
   api
   changelog
