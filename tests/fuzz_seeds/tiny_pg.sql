SET client_encoding = 'UTF8';
CREATE TABLE public.users (
    id integer NOT NULL,
    email text NOT NULL,
    first_name character varying(30),
    phone text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);
CREATE TABLE public.orders (
    order_id integer NOT NULL,
    user_id integer NOT NULL,
    note text
);
ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_pkey PRIMARY KEY (order_id);
ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id);
COPY public.users (id, email, first_name, phone) FROM stdin;
1	alice@example.com	Alice	+1 415 555 1234
2	bob@example.org	Bob	\N
\.
COPY public.orders (order_id, user_id, note) FROM stdin;
10	1	contact alice@example.com or 415-555-1234
11	2	nothing personal here
\.
