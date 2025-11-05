import os
from flask import Flask, render_template, request, redirect, url_for, flash, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, current_user, login_required
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, date, timedelta, time

# --- App Configuration ---

app = Flask(__name__)
app.config['SECRET_KEY'] = 'a_very_secret_key_that_should_be_changed'
basedir = os.path.abspath(os.path.dirname(__file__))
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'database.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'

# --- Database Models ---

class User(db.Model, UserMixin):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(50), nullable=False)  # 'admin', 'doctor', 'patient'

    # Relationships
    patient = db.relationship('Patient', back_populates='user', uselist=False, cascade="all, delete-orphan")
    doctor = db.relationship('Doctor', back_populates='user', uselist=False, cascade="all, delete-orphan")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Department(db.Model):
    __tablename__ = 'department'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    description = db.Column(db.String(255))
    doctors = db.relationship('Doctor', back_populates='specialization', lazy=True)

class Doctor(db.Model):
    __tablename__ = 'doctor'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    specialization_id = db.Column(db.Integer, db.ForeignKey('department.id'), nullable=False)

    # Relationships
    user = db.relationship('User', back_populates='doctor')
    specialization = db.relationship('Department', back_populates='doctors')
    availabilities = db.relationship('DoctorAvailability', back_populates='doctor', cascade="all, delete-orphan")
    appointments = db.relationship('Appointment', back_populates='doctor', lazy=True)

class Patient(db.Model):
    __tablename__ = 'patient'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    dob = db.Column(db.Date)
    contact = db.Column(db.String(50))

    # Relationships
    user = db.relationship('User', back_populates='patient')
    appointments = db.relationship('Appointment', back_populates='patient', lazy=True)

class DoctorAvailability(db.Model):
    __tablename__ = 'doctor_availability'
    id = db.Column(db.Integer, primary_key=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey('doctor.id'), nullable=False)
    date = db.Column(db.Date, nullable=False)
    start_time = db.Column(db.Time, nullable=False)
    end_time = db.Column(db.Time, nullable=False)

    # Relationships
    doctor = db.relationship('Doctor', back_populates='availabilities')

    __table_args__ = (db.UniqueConstraint('doctor_id', 'date', 'start_time', name='_doctor_date_start_uc'),)

class Appointment(db.Model):
    __tablename__ = 'appointment'
    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(db.Integer, db.ForeignKey('patient.id'), nullable=False)
    doctor_id = db.Column(db.Integer, db.ForeignKey('doctor.id'), nullable=False)
    appointment_datetime = db.Column(db.DateTime, nullable=False)
    status = db.Column(db.String(50), nullable=False, default='Booked')  # Booked, Completed, Cancelled

    # Relationships
    patient = db.relationship('Patient', back_populates='appointments')
    doctor = db.relationship('Doctor', back_populates='appointments')
    treatment = db.relationship('Treatment', back_populates='appointment', uselist=False, cascade="all, delete-orphan")

class Treatment(db.Model):
    __tablename__ = 'treatment'
    id = db.Column(db.Integer, primary_key=True)
    appointment_id = db.Column(db.Integer, db.ForeignKey('appointment.id'), nullable=False)
    diagnosis = db.Column(db.Text, nullable=False)
    prescription = db.Column(db.Text)
    notes = db.Column(db.Text)

    # Relationships
    appointment = db.relationship('Appointment', back_populates='treatment')


# --- Flask-Login Helper ---

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# --- Role-based Access Decorators ---

from functools import wraps

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash('You do not have permission to access this page.', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def doctor_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'doctor':
            flash('You do not have permission to access this page.', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def patient_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'patient':
            flash('You do not have permission to access this page.', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


# --- Core Routes (Auth & Home) ---

@app.route('/')
@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()

        if user and user.check_password(password):
            login_user(user)
            flash('Logged in successfully!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'danger')

    return render_template('index.html', title='Login')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        password_confirm = request.form.get('password_confirm')
        name = request.form.get('name')

        if password != password_confirm:
            flash('Passwords do not match.', 'danger')
            return redirect(url_for('register'))

        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash('Username already exists.', 'danger')
            return redirect(url_for('register'))

        new_user = User(username=username, role='patient')
        new_user.set_password(password)

        db.session.add(new_user)
        db.session.commit() # Commit to get new_user.id

        new_patient = Patient(user_id=new_user.id, name=name)
        db.session.add(new_patient)
        db.session.commit()

        login_user(new_user)
        flash('Registration successful! Please complete your profile.', 'success')
        return redirect(url_for('patient_profile'))

    return render_template('register.html', title='Register')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    if current_user.role == 'admin':
        return redirect(url_for('admin_dashboard'))
    elif current_user.role == 'doctor':
        return redirect(url_for('doctor_dashboard'))
    elif current_user.role == 'patient':
        return redirect(url_for('patient_dashboard'))
    else:
        abort(403)

# --- Admin Routes ---

@app.route('/admin/dashboard')
@login_required
@admin_required
def admin_dashboard():
    doctor_count = Doctor.query.count()
    patient_count = Patient.query.count()
    appointment_count = Appointment.query.count()
    stats = {
        'doctors': doctor_count,
        'patients': patient_count,
        'appointments': appointment_count
    }
    return render_template('admin_dashboard.html', title='Admin Dashboard', stats=stats)

@app.route('/admin/doctors', methods=['GET', 'POST'])
@login_required
@admin_required
def admin_manage_doctors():
    if request.method == 'POST':
        # Add new doctor
        username = request.form.get('username')
        password = request.form.get('password')
        name = request.form.get('name')
        specialization_id = request.form.get('specialization_id')

        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash('Username already exists.', 'danger')
        else:
            new_user = User(username=username, role='doctor')
            new_user.set_password(password)
            db.session.add(new_user)
            db.session.commit()

            new_doctor = Doctor(user_id=new_user.id, name=name, specialization_id=specialization_id)
            db.session.add(new_doctor)
            db.session.commit()
            flash('Doctor added successfully.', 'success')

        return redirect(url_for('admin_manage_doctors'))

    doctors = Doctor.query.all()
    departments = Department.query.all()
    return render_template('admin_manage_doctors.html', title='Manage Doctors', doctors=doctors, departments=departments)

@app.route('/admin/doctors/edit/<int:doc_id>', methods=['POST'])
@login_required
@admin_required
def admin_edit_doctor(doc_id):
    doctor = Doctor.query.get_or_404(doc_id)
    doctor.name = request.form.get('name')
    doctor.specialization_id = request.form.get('specialization_id')

    username = request.form.get('username')
    if doctor.user.username != username:
        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash('Username already taken.', 'danger')
            return redirect(url_for('admin_manage_doctors'))
        doctor.user.username = username

    db.session.commit()
    flash('Doctor details updated.', 'success')
    return redirect(url_for('admin_manage_doctors'))

@app.route('/admin/doctors/delete/<int:doc_id>', methods=['POST'])
@login_required
@admin_required
def admin_delete_doctor(doc_id):
    doctor = Doctor.query.get_or_404(doc_id)
    user = doctor.user

    # Be careful with dependencies. We assume cascade delete works for relationships.
    db.session.delete(doctor)
    db.session.delete(user)
    db.session.commit()
    flash('Doctor and associated user account deleted.', 'success')
    return redirect(url_for('admin_manage_doctors'))


@app.route('/admin/patients', methods=['GET'])
@login_required
@admin_required
def admin_manage_patients():
    search_term = request.args.get('search')
    if search_term:
        patients = Patient.query.filter(
            (Patient.name.ilike(f'%{search_term}%')) |
            (Patient.contact.ilike(f'%{search_term}%')) |
            (Patient.id.ilike(f'%{search_term}%'))
        ).all()
    else:
        patients = Patient.query.all()

    return render_template('admin_manage_patients.html', title='Manage Patients', patients=patients, search_term=search_term)

@app.route('/admin/patients/delete/<int:pat_id>', methods=['POST'])
@login_required
@admin_required
def admin_delete_patient(pat_id):
    patient = Patient.query.get_or_404(pat_id)
    user = patient.user

    # Cascade delete should handle appointments, etc.
    db.session.delete(patient)
    db.session.delete(user)
    db.session.commit()
    flash('Patient and associated user account deleted.', 'success')
    return redirect(url_for('admin_manage_patients'))

@app.route('/admin/appointments')
@login_required
@admin_required
def admin_manage_appointments():
    appointments = Appointment.query.all() # Consider pagination for large datasets
    return render_template('admin_manage_appointments.html', title='Manage Appointments', appointments=appointments)


# --- Doctor Routes ---

@app.route('/doctor/dashboard')
@login_required
@doctor_required
def doctor_dashboard():
    doctor = current_user.doctor
    today = date.today()
    upcoming_appointments = Appointment.query.filter(
        Appointment.doctor_id == doctor.id,
        Appointment.status == 'Booked',
        db.func.date(Appointment.appointment_datetime) >= today
    ).all() # Sorted by date is better

    return render_template('doctor_dashboard.html', title='Doctor Dashboard', appointments=upcoming_appointments)

@app.route('/doctor/availability', methods=['GET', 'POST'])
@login_required
@doctor_required
def doctor_availability():
    doctor = current_user.doctor
    if request.method == 'POST':
        date_str = request.form.get('date')
        start_time_str = request.form.get('start_time')
        end_time_str = request.form.get('end_time')

        try:
            avail_date = datetime.strptime(date_str, '%Y-%m-%d').date()
            start_time = datetime.strptime(start_time_str, '%H:%M').time()
            end_time = datetime.strptime(end_time_str, '%H:%M').time()

            if avail_date < date.today():
                flash('Cannot set availability for a past date.', 'danger')
            elif start_time >= end_time:
                flash('Start time must be before end time.', 'danger')
            else:
                # Check for overlapping availability
                existing = DoctorAvailability.query.filter(
                    DoctorAvailability.doctor_id == doctor.id,
                    DoctorAvailability.date == avail_date,
                    DoctorAvailability.start_time < end_time,
                    DoctorAvailability.end_time > start_time
                ).first()

                if existing:
                    flash('This time slot overlaps with an existing one.', 'danger')
                else:
                    new_availability = DoctorAvailability(
                        doctor_id=doctor.id,
                        date=avail_date,
                        start_time=start_time,
                        end_time=end_time
                    )
                    db.session.add(new_availability)
                    db.session.commit()
                    flash('Availability added successfully.', 'success')

        except ValueError:
            flash('Invalid date or time format.', 'danger')

        return redirect(url_for('doctor_availability'))

    # Get availability for the next 7 days
    today = date.today()
    next_7_days = today + timedelta(days=7)
    availabilities = DoctorAvailability.query.filter(
        DoctorAvailability.doctor_id == doctor.id,
        DoctorAvailability.date >= today,
        DoctorAvailability.date <= next_7_days
    ).all()

    return render_template('doctor_availability.html', title='Manage Availability', availabilities=availabilities)

@app.route('/doctor/availability/delete/<int:avail_id>', methods=['POST'])
@login_required
@doctor_required
def delete_availability(avail_id):
    availability = DoctorAvailability.query.get_or_404(avail_id)
    if availability.doctor_id != current_user.doctor.id:
        abort(403)

    db.session.delete(availability)
    db.session.commit()
    flash('Availability slot removed.', 'success')
    return redirect(url_for('doctor_availability'))

@app.route('/doctor/appointment/complete/<int:appt_id>', methods=['GET', 'POST'])
@login_required
@doctor_required
def complete_appointment(appt_id):
    appointment = Appointment.query.get_or_404(appt_id)
    doctor = current_user.doctor

    # Security check: Ensure this appointment belongs to this doctor
    if appointment.doctor_id != doctor.id:
        abort(403)

    if request.method == 'POST':
        diagnosis = request.form.get('diagnosis')
        prescription = request.form.get('prescription')
        notes = request.form.get('notes')

        if not diagnosis:
            flash('Diagnosis is required.', 'danger')
        else:
            new_treatment = Treatment(
                appointment_id=appointment.id,
                diagnosis=diagnosis,
                prescription=prescription,
                notes=notes
            )
            db.session.add(new_treatment)

            appointment.status = 'Completed'
            db.session.commit()

            flash('Treatment notes saved and appointment marked as completed.', 'success')
            return redirect(url_for('doctor_dashboard'))

    return render_template('complete_appointment.html', title='Complete Appointment', appointment=appointment)

@app.route('/doctor/appointment/cancel/<int:appt_id>', methods=['POST'])
@login_required
@doctor_required
def doctor_cancel_appointment(appt_id):
    appointment = Appointment.query.get_or_404(appt_id)
    if appointment.doctor_id != current_user.doctor.id:
        abort(403)

    appointment.status = 'Cancelled'
    db.session.commit()
    flash('Appointment has been cancelled.', 'success')
    return redirect(url_for('doctor_dashboard'))

@app.route('/doctor/patient_history/<int:pat_id>')
@login_required
@doctor_required
def doctor_view_patient_history(pat_id):
    patient = Patient.query.get_or_404(pat_id)
    history = Appointment.query.filter(
        Appointment.patient_id == pat_id,
        Appointment.status == 'Completed'
    ).order_by(Appointment.appointment_datetime.desc()).all()

    return render_template('view_history.html', title=f"History for {patient.name}", patient=patient, history=history)

# --- Patient Routes ---

@app.route('/patient/dashboard')
@login_required
@patient_required
def patient_dashboard():
    patient = current_user.patient
    today = datetime.now()

    upcoming_appointments = Appointment.query.filter(
        Appointment.patient_id == patient.id,
        Appointment.status == 'Booked',
        Appointment.appointment_datetime >= today
    ).order_by(Appointment.appointment_datetime.asc()).all()

    past_appointments = Appointment.query.filter(
        Appointment.patient_id == patient.id,
        Appointment.status != 'Booked',
        Appointment.appointment_datetime < today
    ).order_by(Appointment.appointment_datetime.desc()).limit(5).all()

    departments = Department.query.all()

    return render_template('patient_dashboard.html',
                           title='Patient Dashboard',
                           departments=departments,
                           upcoming=upcoming_appointments,
                           past=past_appointments)

@app.route('/patient/profile', methods=['GET', 'POST'])
@login_required
@patient_required
def patient_profile():
    patient = current_user.patient
    if request.method == 'POST':
        patient.name = request.form.get('name')
        patient.contact = request.form.get('contact')
        dob_str = request.form.get('dob')

        try:
            patient.dob = datetime.strptime(dob_str, '%Y-%m-%d').date()
        except (ValueError, TypeError):
            patient.dob = None # Or flash a message

        db.session.commit()
        flash('Profile updated successfully.', 'success')
        return redirect(url_for('patient_profile'))

    return render_template('patient_profile.html', title='My Profile', patient=patient)

@app.route('/patient/history')
@login_required
@patient_required
def patient_history():
    patient = current_user.patient
    history = Appointment.query.filter(
        Appointment.patient_id == patient.id,
        Appointment.status == 'Completed'
    ).order_by(Appointment.appointment_datetime.desc()).all()

    return render_template('view_history.html', title='My Treatment History', patient=patient, history=history)

@app.route('/patient/book', methods=['GET', 'POST'])
@login_required
@patient_required
def book_appointment():
    search_spec_id = request.args.get('specialization_id', type=int)
    search_doc_id = request.args.get('doctor_id', type=int)

    departments = Department.query.all()
    doctors = []
    availability_slots = []
    selected_doctor = None

    if search_spec_id:
        doctors = Doctor.query.filter_by(specialization_id=search_spec_id).all()

    if search_doc_id:
        # User has selected a doctor, show their availability
        selected_doctor = Doctor.query.get(search_doc_id)
        if not selected_doctor:
            abort(404)

        # We need to find availability and generate 30-minute slots
        today = date.today()
        next_7_days = today + timedelta(days=7)
        doctor_availabilities = DoctorAvailability.query.filter(
            DoctorAvailability.doctor_id == search_doc_id,
            DoctorAvailability.date >= today,
            DoctorAvailability.date <= next_7_days
        ).all()

        # Generate 30-minute slots
        for avail in doctor_availabilities:
            start = datetime.combine(avail.date, avail.start_time)
            end = datetime.combine(avail.date, avail.end_time)

            while start + timedelta(minutes=30) <= end:
                slot_time = start
                start += timedelta(minutes=30)

                # Check if this slot is already booked
                is_booked = Appointment.query.filter(
                    Appointment.doctor_id == search_doc_id,
                    Appointment.appointment_datetime == slot_time,
                    Appointment.status == 'Booked'
                ).first()

                if not is_booked:
                    availability_slots.append(slot_time)

    if request.method == 'POST':
        # This is the final booking confirmation
        try:
            doc_id = int(request.form.get('doctor_id'))
            slot_str = request.form.get('slot')

            if not doc_id or not slot_str:
                raise ValueError("Missing form data")

            slot_datetime = datetime.fromisoformat(slot_str)

            # Final check for conflicts (race condition)
            is_booked = Appointment.query.filter(
                Appointment.doctor_id == doc_id,
                Appointment.appointment_datetime == slot_datetime,
                Appointment.status == 'Booked'
            ).first()

            if is_booked:
                flash('Sorry, this slot was just booked by someone else. Please select another.', 'danger')
                return redirect(url_for('book_appointment', doctor_id=doc_id))

            new_appointment = Appointment(
                patient_id=current_user.patient.id,
                doctor_id=doc_id,
                appointment_datetime=slot_datetime,
                status='Booked'
            )
            db.session.add(new_appointment)
            db.session.commit()

            flash('Appointment booked successfully!', 'success')
            return redirect(url_for('patient_dashboard'))

        except Exception as e:
            flash(f'An error occurred while booking: {e}', 'danger')
            return redirect(url_for('book_appointment'))

    return render_template('book_appointment.html',
                           title='Book Appointment',
                           departments=departments,
                           doctors=doctors,
                           selected_doctor=selected_doctor,
                           availability_slots=availability_slots,
                           search_spec_id=search_spec_id,
                           search_doc_id=search_doc_id)


@app.route('/patient/appointment/cancel/<int:appt_id>', methods=['POST'])
@login_required
@patient_required
def patient_cancel_appointment(appt_id):
    appointment = Appointment.query.get_or_404(appt_id)
    if appointment.patient_id != current_user.patient.id:
        abort(403)

    # Optional: Add logic to prevent cancelling too close to the appointment time

    appointment.status = 'Cancelled'
    db.session.commit()
    flash('Your appointment has been cancelled.', 'success')
    return redirect(url_for('patient_dashboard'))


# --- Database Initialization ---
def init_database():
    with app.app_context():
        db.create_all()

        # Check if admin user exists
        admin_user = User.query.filter_by(role='admin').first()
        if not admin_user:
            print("Creating admin user...")
            admin_user = User(username='admin', role='admin')
            admin_user.set_password('admin123') # CHANGE THIS in production
            db.session.add(admin_user)
            db.session.commit()
            print("Admin user created with username 'admin' and password 'admin123'")

        # Check if departments exist
        if Department.query.count() == 0:
            print("Creating default departments...")
            depts = [
                'Cardiology', 'Neurology', 'Orthopedics', 'Pediatrics',
                'Dermatology', 'General Medicine', 'Ophthalmology'
            ]
            for dept_name in depts:
                db.session.add(Department(name=dept_name))
            db.session.commit()
            print(f"Created {len(depts)} departments.")


# --- Run Application ---
if __name__ == '__main__':
    init_database()
    app.run(debug=True)